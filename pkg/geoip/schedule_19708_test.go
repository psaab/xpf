package geoip

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type controllableTicker struct {
	mu       sync.Mutex
	now      time.Time
	created  int
	stopped  int
	interval time.Duration
	nextFire time.Time
	ch       chan time.Time
}

func (ct *controllableTicker) factory(d time.Duration) (<-chan time.Time, func()) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.created++
	ct.interval = d
	ct.nextFire = ct.now.Add(d)
	ch := make(chan time.Time, 4)
	ct.ch = ch
	return ch, func() {
		ct.mu.Lock()
		ct.stopped++
		ct.mu.Unlock()
	}
}

func (ct *controllableTicker) advance(delta time.Duration) {
	ct.mu.Lock()
	ct.now = ct.now.Add(delta)
	for ct.interval > 0 && !ct.now.Before(ct.nextFire) {
		ct.ch <- ct.nextFire
		ct.nextFire = ct.nextFire.Add(ct.interval)
	}
	ct.mu.Unlock()
}

// TestApplyConfigPreservesRefreshDeadlineWhenUnchanged_19708 pins #19708:
// repeated unrelated ApplyConfig calls at half intervals must keep the
// original refresh ticker/deadline intact so RefreshNow still fires at the
// original interval, while an actual interval or provider change rearms the
// scheduler.
func TestApplyConfigPreservesRefreshDeadlineWhenUnchanged_19708(t *testing.T) {
	fixtures := handBuiltFixtures()
	cPath := writeFixture(t, "sched_19708", fixtures["country4_24"])

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	refreshed := make(chan struct{}, 4)
	var fetches atomic.Int32
	httpDo = func(req *http.Request) (*http.Response, error) {
		fetches.Add(1)
		select {
		case refreshed <- struct{}{}:
		default:
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"ETag": []string{`"v1"`}},
			Body:       io.NopCloser(bytes.NewReader(fixtures["country4_24"])),
		}, nil
	}

	ct := &controllableTicker{now: time.Unix(1_730_000_000, 0)}
	mgr := NewManager(nil)
	mgr.newTicker = ct.factory
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: cPath,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geoip.example.com/country.mmdb",
		Interval:      time.Hour,
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}
	// Wait briefly for loop goroutine to create ticker.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ct.mu.Lock()
		n := ct.created
		ct.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Simulate unrelated commits at +30m and +50m: scheduler must NOT restart.
	ct.advance(30 * time.Minute)
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("half-interval ApplyConfig: %v", err)
	}
	ct.advance(20 * time.Minute)
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("late-interval ApplyConfig: %v", err)
	}

	ct.mu.Lock()
	createdBefore := ct.created
	stoppedBefore := ct.stopped
	ct.mu.Unlock()
	if createdBefore != 1 || stoppedBefore != 0 {
		t.Fatalf("unchanged ApplyConfig restarted scheduler: created=%d stopped=%d, want 1/0",
			createdBefore, stoppedBefore)
	}

	// Advance final 10m to hit original +60m deadline -> RefreshNow must fire.
	ct.advance(10 * time.Minute)
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduled refresh did not fire at original 1h deadline after unrelated ApplyConfigs")
	}

	// Changing interval MUST rearm the scheduler with the new interval.
	cfg2 := cfg
	cfg2.Interval = 2 * time.Hour
	if err := mgr.ApplyConfig(cfg2); err != nil {
		t.Fatalf("interval-change ApplyConfig: %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ct.mu.Lock()
		n := ct.created
		ct.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ct.mu.Lock()
	gotCreated, gotStopped, gotInterval := ct.created, ct.stopped, ct.interval
	ct.mu.Unlock()
	if gotCreated != 2 || gotStopped != 1 || gotInterval != 2*time.Hour {
		t.Fatalf("interval change did not rearm: created=%d stopped=%d interval=%v",
			gotCreated, gotStopped, gotInterval)
	}
}
