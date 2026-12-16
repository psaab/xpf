package geoip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestAutoUpdateStartupRefreshRestartFreshVsOverdueAndBackoff_20045 pins #20045:
//  1. First enable with an empty StateDir downloads immediately without waiting
//     for a periodic ticker tick.
//  2. Restart with a fresh on-disk DB (< Interval) does NOT duplicate the
//     fetch immediately, and schedules catch-up for the remaining Interval-age
//     rather than pushing out a full new interval.
//  3. Restart with an overdue on-disk DB (>= Interval) downloads immediately
//     without waiting for a periodic ticker tick.
//  4. Transient failure on startup arms bounded exponential retry backoff and
//     recovers when the retry timer fires.
func TestAutoUpdateStartupRefreshRestartFreshVsOverdueAndBackoff_20045(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryBytes := fixtures["country4_24"]

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	var fetches atomic.Int32
	fetchedCh := make(chan struct{}, 8)
	var failFirst atomic.Bool
	httpDo = func(req *http.Request) (*http.Response, error) {
		fetches.Add(1)
		if failFirst.Load() {
			return nil, errors.New("temporary boot network outage")
		}
		select {
		case fetchedCh <- struct{}{}:
		default:
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"ETag": []string{`"v1"`}},
			Body:       io.NopCloser(bytes.NewReader(countryBytes)),
		}, nil
	}

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Fresh install with empty StateDir -> immediate download without advancing ticker.
	stateDir := t.TempDir()
	ct1 := &controllableTicker{now: baseNow}
	mgr1 := NewManager(nil)
	mgr1.newTicker = ct1.factory
	mgr1.nowFn = func() time.Time { return baseNow }
	t.Cleanup(mgr1.Close)

	cfg := ManagerConfig{
		StateDir:   stateDir,
		AutoUpdate: true,
		Provider:   ProviderCustom,
		URL:        "https://geoip.example.com/country.mmdb",
		Interval:   24 * time.Hour,
	}
	if err := mgr1.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig(empty StateDir): %v", err)
	}
	select {
	case <-fetchedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("first enable with empty StateDir did not download immediately without ticker tick")
	}
	// Wait briefly for reload to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr1.Lookup(netip.MustParseAddr("1.1.1.1")).FoundCountry {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !mgr1.Lookup(netip.MustParseAddr("1.1.1.1")).FoundCountry {
		t.Fatal("country DB not loaded after immediate startup download")
	}
	mgr1.Close()

	// 2. Restart with fresh file (6h old < 24h interval) -> NO immediate fetch,
	//    one-shot catch-up timer armed for remaining 18h.
	destPath := filepath.Join(stateDir, DefaultFileName(DownloadRequest{Provider: ProviderCustom, ASN: false}))
	freshMod := baseNow.Add(-6 * time.Hour)
	if err := os.Chtimes(destPath, freshMod, freshMod); err != nil {
		t.Fatalf("Chtimes(fresh): %v", err)
	}
	fetches.Store(0)
	var timerMu sync.Mutex
	var armedDelays []time.Duration
	var timerCh chan time.Time
	armedSig := make(chan struct{}, 4)

	ct2 := &controllableTicker{now: baseNow}
	mgr2 := NewManager(nil)
	mgr2.newTicker = ct2.factory
	mgr2.nowFn = func() time.Time { return baseNow }
	mgr2.newTimer = func(d time.Duration) (<-chan time.Time, func()) {
		timerMu.Lock()
		armedDelays = append(armedDelays, d)
		ch := make(chan time.Time, 1)
		timerCh = ch
		timerMu.Unlock()
		select {
		case armedSig <- struct{}{}:
		default:
		}
		return ch, func() {}
	}
	t.Cleanup(mgr2.Close)

	if err := mgr2.ApplyConfig(cfg); err != nil {
		t.Fatalf("restart ApplyConfig(fresh): %v", err)
	}
	select {
	case <-armedSig:
	case <-time.After(2 * time.Second):
		t.Fatal("fresh restart did not arm remaining-age catch-up timer")
	}
	if got := fetches.Load(); got != 0 {
		t.Fatalf("fresh restart performed %d immediate fetches, want 0", got)
	}
	timerMu.Lock()
	gotDelay := armedDelays[0]
	timerMu.Unlock()
	if gotDelay != 18*time.Hour {
		t.Fatalf("fresh restart catch-up delay = %v, want 18h (Interval - age)", gotDelay)
	}
	mgr2.Close()

	// 3. Restart with overdue file (25h old >= 24h interval) -> immediate fetch without tick.
	staleMod := baseNow.Add(-25 * time.Hour)
	if err := os.Chtimes(destPath, staleMod, staleMod); err != nil {
		t.Fatalf("Chtimes(stale): %v", err)
	}
	fetches.Store(0)
	ct3 := &controllableTicker{now: baseNow}
	mgr3 := NewManager(nil)
	mgr3.newTicker = ct3.factory
	mgr3.nowFn = func() time.Time { return baseNow }
	t.Cleanup(mgr3.Close)

	if err := mgr3.ApplyConfig(cfg); err != nil {
		t.Fatalf("restart ApplyConfig(overdue): %v", err)
	}
	select {
	case <-fetchedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("overdue restart did not download immediately without ticker tick")
	}
	if fetches.Load() < 1 {
		t.Fatal("overdue restart made no HTTP request")
	}
	mgr3.Close()

	// 4. Startup transient failure -> bounded exponential retry backoff (30s, 60s), recovers on retry.
	failFirst.Store(true)
	fetches.Store(0)
	timerMu.Lock()
	armedDelays = nil
	timerMu.Unlock()

	emptyDir := t.TempDir()
	cfgRetry := cfg
	cfgRetry.StateDir = emptyDir
	ct4 := &controllableTicker{now: baseNow}
	mgr4 := NewManager(nil)
	mgr4.newTicker = ct4.factory
	mgr4.nowFn = func() time.Time { return baseNow }
	mgr4.newTimer = func(d time.Duration) (<-chan time.Time, func()) {
		timerMu.Lock()
		armedDelays = append(armedDelays, d)
		ch := make(chan time.Time, 1)
		timerCh = ch
		timerMu.Unlock()
		select {
		case armedSig <- struct{}{}:
		default:
		}
		return ch, func() {}
	}
	t.Cleanup(mgr4.Close)

	if err := mgr4.ApplyConfig(cfgRetry); err != nil {
		t.Fatalf("ApplyConfig(retry): %v", err)
	}
	// First failure arms 30s backoff.
	select {
	case <-armedSig:
	case <-time.After(2 * time.Second):
		t.Fatal("failed startup did not arm first backoff timer")
	}
	// Fire first retry while still failing -> arms 60s backoff.
	timerMu.Lock()
	ch1 := timerCh
	timerMu.Unlock()
	ch1 <- baseNow.Add(30 * time.Second)
	select {
	case <-armedSig:
	case <-time.After(2 * time.Second):
		t.Fatal("second failure did not arm doubled backoff timer")
	}
	timerMu.Lock()
	delaysCopy := append([]time.Duration(nil), armedDelays...)
	ch2 := timerCh
	timerMu.Unlock()
	if len(delaysCopy) < 2 || delaysCopy[0] != geoIPRetryBaseDelay || delaysCopy[1] != 2*geoIPRetryBaseDelay {
		t.Fatalf("retry backoff delays = %v, want [%v %v]", delaysCopy, geoIPRetryBaseDelay, 2*geoIPRetryBaseDelay)
	}

	// Recover on next retry -> loads DB cleanly.
	failFirst.Store(false)
	ch2 <- baseNow.Add(90 * time.Second)
	select {
	case <-fetchedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("retry recovery did not fetch DB")
	}
	mgr4.Close()

	// 5. Confirmed 304 / identical-SHA refresh updates on-disk freshness so a
	//    subsequent restart does NOT re-download immediately.
	staleDir := t.TempDir()
	staleDest := filepath.Join(staleDir, DefaultFileName(DownloadRequest{Provider: ProviderCustom, ASN: false}))
	if err := os.WriteFile(staleDest, countryBytes, 0o644); err != nil {
		t.Fatalf("WriteFile(staleDest): %v", err)
	}
	oldMod := baseNow.Add(-25 * time.Hour)
	if err := os.Chtimes(staleDest, oldMod, oldMod); err != nil {
		t.Fatalf("Chtimes(oldMod): %v", err)
	}
	fetches.Store(0)
	mgr5 := NewManager(nil)
	mgr5.nowFn = func() time.Time { return baseNow }
	t.Cleanup(mgr5.Close)
	cfg5 := ManagerConfig{
		StateDir:   staleDir,
		AutoUpdate: true,
		Provider:   ProviderCustom,
		URL:        "https://geoip.example.com/country.mmdb",
	}
	if err := mgr5.ApplyConfig(cfg5); err != nil {
		t.Fatalf("ApplyConfig(mgr5): %v", err)
	}
	// RefreshNow returns identical bytes (NotModified=true) -> must refresh mtime.
	if err := mgr5.RefreshNow(context.Background()); err != nil {
		t.Fatalf("RefreshNow(same-SHA): %v", err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("same-SHA RefreshNow fetches = %d, want 1", fetches.Load())
	}
	mgr5.Close()

	// Fresh restart against staleDir must see refreshed mtime (age=0 < 24h) -> 0 startup fetches.
	fetches.Store(0)
	ct5 := &controllableTicker{now: baseNow}
	mgr5Restart := NewManager(nil)
	mgr5Restart.newTicker = ct5.factory
	mgr5Restart.nowFn = func() time.Time { return baseNow }
	t.Cleanup(mgr5Restart.Close)
	cfg5Restart := cfg5
	cfg5Restart.Interval = 24 * time.Hour
	if err := mgr5Restart.ApplyConfig(cfg5Restart); err != nil {
		t.Fatalf("ApplyConfig(mgr5Restart): %v", err)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ct5.mu.Lock()
		n := ct5.created
		ct5.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := fetches.Load(); got != 0 {
		t.Fatalf("restart after confirmed up-to-date check fetched %d times, want 0", got)
	}
	mgr5Restart.Close()

	// 6. Canceled RefreshNow while another RefreshNow holds the semaphore returns
	//    context.Canceled promptly instead of blocking until the other completes.
	inFlight := make(chan struct{})
	release := make(chan struct{})
	httpDo = func(req *http.Request) (*http.Response, error) {
		select {
		case <-inFlight:
		default:
			close(inFlight)
		}
		<-release
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(countryBytes)),
		}, nil
	}
	mgr6 := NewManager(nil)
	t.Cleanup(mgr6.Close)
	if err := mgr6.ApplyConfig(ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Provider:   ProviderCustom,
		URL:        "https://geoip.example.com/country.mmdb",
	}); err != nil {
		t.Fatalf("ApplyConfig(mgr6): %v", err)
	}
	doneFirst := make(chan error, 1)
	go func() {
		doneFirst <- mgr6.RefreshNow(context.Background())
	}()
	<-inFlight

	cancelCtx, cancelSecond := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancelSecond()
	start := time.Now()
	err := mgr6.RefreshNow(cancelCtx)
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("concurrent canceled RefreshNow err = %v, want context cancellation", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("canceled RefreshNow stalled for %v behind active refresh", time.Since(start))
	}
	close(release)
	if err := <-doneFirst; err != nil {
		t.Fatalf("first RefreshNow failed: %v", err)
	}
}
