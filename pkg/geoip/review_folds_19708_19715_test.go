package geoip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestConcurrentApplyConfigAndCloseNoGoroutineLeak_19708 pins the #19708 review
// fix: concurrent ApplyConfig and Close calls serialize via configMu and never
// leak an unstoppable refresh goroutine or resurrect one after Close().
func TestConcurrentApplyConfigAndCloseNoGoroutineLeak_19708(t *testing.T) {
	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	httpDo = func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New("offline test stub")
	}

	var liveTickers atomic.Int64
	var startedTickers atomic.Int64

	mgr := NewManager(nil)
	mgr.newTicker = func(_ time.Duration) (<-chan time.Time, func()) {
		liveTickers.Add(1)
		startedTickers.Add(1)
		ch := make(chan time.Time)
		var once sync.Once
		return ch, func() {
			once.Do(func() {
				liveTickers.Add(-1)
			})
		}
	}
	mgr.newTimer = func(_ time.Duration) (<-chan time.Time, func()) {
		return make(chan time.Time), func() {}
	}

	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = mgr.ApplyConfig(ManagerConfig{
					StateDir:   dir,
					AutoUpdate: true,
					Provider:   ProviderCustom,
					URL:        "https://geoip.example.com/c.mmdb",
					Interval:   time.Duration(idx+j+1) * time.Minute,
				})
			}
		}(i)
	}
	wg.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for liveTickers.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if live := liveTickers.Load(); live != 1 {
		t.Fatalf("expected exactly 1 live refresh ticker after concurrent ApplyConfig, got %d (started=%d)", live, startedTickers.Load())
	}

	// Race Close against late ApplyConfig calls.
	var wg2 sync.WaitGroup
	wg2.Add(2)
	go func() {
		defer wg2.Done()
		mgr.Close()
	}()
	go func() {
		defer wg2.Done()
		for j := 0; j < 10; j++ {
			_ = mgr.ApplyConfig(ManagerConfig{
				StateDir:   dir,
				AutoUpdate: true,
				Provider:   ProviderCustom,
				URL:        "https://geoip.example.com/c.mmdb",
				Interval:   time.Duration(j+100) * time.Minute,
			})
		}
	}()
	wg2.Wait()

	if live := liveTickers.Load(); live != 0 {
		t.Fatalf("leaked %d live refresh ticker(s) after Close()", live)
	}
}

// TestDispatchSnapshotSerializedMonotonic_19715 pins the #19715 review fix:
// dispatchSnapshot serializes on dispatchMu and re-reads current m.snapshot so
// concurrent reloads/clears can never deliver an older generation after a
// newer one.
func TestDispatchSnapshotSerializedMonotonic_19715(t *testing.T) {
	var delivered []uint64
	var mu sync.Mutex
	inFirst := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once

	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)
	mgr.SetOnUpdateChecked(func(s *TableSnapshot) error {
		firstOnce.Do(func() {
			close(inFirst)
			<-releaseFirst
		})
		mu.Lock()
		delivered = append(delivered, s.Generation)
		mu.Unlock()
		return nil
	})

	// Put Gen 1 in m.snapshot and start dispatching it.
	mgr.mu.Lock()
	mgr.snapshot = &TableSnapshot{Generation: 1}
	mgr.mu.Unlock()

	done1 := make(chan error, 1)
	go func() { done1 <- mgr.dispatchSnapshot() }()
	<-inFirst

	// While Gen 1 is in flight, advance m.snapshot to Gen 2 (empty clear) and
	// launch a second dispatch that blocks on dispatchMu until Gen 1 finishes.
	mgr.mu.Lock()
	mgr.snapshot = &TableSnapshot{Generation: 2}
	mgr.mu.Unlock()

	done2 := make(chan error, 1)
	go func() { done2 <- mgr.dispatchSnapshot() }()

	close(releaseFirst)
	if err := <-done1; err != nil {
		t.Fatalf("dispatch 1: %v", err)
	}
	if err := <-done2; err != nil {
		t.Fatalf("dispatch 2: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 2 || delivered[0] != 1 || delivered[1] != 2 {
		t.Fatalf("delivered generations = %v, want strictly monotonic [1 2]", delivered)
	}
}

// TestPartialRefreshAtomicStatusNoTornOKWindow_19711 pins the #19711 review
// fix: when one product downloads and the companion product fails, status is
// already "partial" with redacted LastError BEFORE synchronous dataplane
// dispatch runs (zero torn "ok" window for concurrent scrapes).
func TestPartialRefreshAtomicStatusNoTornOKWindow_19711(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryBytes := fixtures["country4_24"]

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	httpDo = func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "asn") {
			return nil, errors.New("dial tcp: https://geo.example.com/asn.mmdb?token=secret-tok failed")
		}
		hdr := make(http.Header)
		hdr.Set("ETag", `"c1"`)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(countryBytes)),
		}, nil
	}

	var observedStatus string
	var observedErr string
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)
	mgr.SetOnUpdateChecked(func(_ *TableSnapshot) error {
		st := mgr.Status()
		observedStatus = st.LastRefreshStatus
		observedErr = st.LastError
		return nil
	})

	dir := t.TempDir()
	_ = mgr.ApplyConfig(ManagerConfig{
		StateDir:   dir,
		AutoUpdate: true,
		Provider:   ProviderCustom,
		URL:        "https://geo.example.com/country.mmdb",
		ASNURL:     "https://geo.example.com/asn.mmdb?token=secret-tok",
	})

	if err := mgr.RefreshNow(context.Background()); err == nil {
		t.Fatal("expected partial RefreshNow to return companion product error")
	}
	if observedStatus != "partial" {
		t.Fatalf("status observed during synchronous dispatch = %q, want \"partial\" (no torn ok window)", observedStatus)
	}
	if observedErr == "" || strings.Contains(observedErr, "secret-tok") {
		t.Fatalf("error observed during synchronous dispatch = %q, want non-empty redacted error", observedErr)
	}
}

// TestDeferredSyncAndAckQuerySuppressesRedundantPush_19715 pins the #19715
// review fix: ErrSyncDeferred keeps local status healthy without advancing
// AcknowledgedGeneration, and SetAckQuery reflects background replay so no
// redundant full-table push occurs once acknowledged.
func TestDeferredSyncAndAckQuerySuppressesRedundantPush_19715(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryPath := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(countryPath, fixtures["country4_24"], 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var pushCalls atomic.Int32
	var helperAcked atomic.Uint64

	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)
	mgr.SetOnUpdateChecked(func(_ *TableSnapshot) error {
		pushCalls.Add(1)
		return ErrSyncDeferred
	})
	mgr.SetAckQuery(func() uint64 {
		return helperAcked.Load()
	})

	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: countryPath}); err != nil {
		t.Fatalf("ApplyConfig with deferred helper: %v", err)
	}
	if st := mgr.Status(); st.Generation != 1 || st.LastRefreshStatus != "ok" || st.LastError != "" {
		t.Fatalf("deferred sync corrupted local status: %+v", st)
	}
	if ack := mgr.AcknowledgedGeneration(); ack != 0 {
		t.Fatalf("AcknowledgedGeneration = %d after ErrSyncDeferred, want 0", ack)
	}
	if pushCalls.Load() != 1 {
		t.Fatalf("pushCalls = %d, want 1", pushCalls.Load())
	}

	// Simulate background replay acknowledging generation 1 in userspace.Manager.
	helperAcked.Store(1)
	if ack := mgr.AcknowledgedGeneration(); ack != 1 {
		t.Fatalf("AcknowledgedGeneration = %d after helper ack, want 1", ack)
	}
	if err := mgr.dispatchSnapshot(); err != nil {
		t.Fatalf("dispatchSnapshot after ackQuery match: %v", err)
	}
	if pushCalls.Load() != 1 {
		t.Fatalf("dispatchSnapshot sent redundant push after ackQuery matched: pushCalls=%d, want 1", pushCalls.Load())
	}
}

// TestDownloadDestinationCollisionRelativeAndSymlink_19714 pins the #19714
// runtime canonicalization fix in RefreshNow for symlinked ancestor directories
// (even with nonexistent target leaf files).
func TestDownloadDestinationCollisionRelativeAndSymlink_19714(t *testing.T) {
	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	httpCalls := 0
	httpDo = func(_ *http.Request) (*http.Response, error) {
		httpCalls++
		return nil, errors.New("must not reach network on colliding destinations")
	}

	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)
	_ = mgr.ApplyConfig(ManagerConfig{
		CountryDBPath: filepath.Join(realDir, "nonexistent-shared.mmdb"),
		ASNDBPath:     filepath.Join(linkDir, "nonexistent-shared.mmdb"),
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geo.example.com/c.mmdb",
		ASNURL:        "https://geo.example.com/a.mmdb",
	})
	err := mgr.RefreshNow(context.Background())
	if err == nil || !strings.Contains(err.Error(), "same download destination") {
		t.Fatalf("RefreshNow symlink collision err = %v, want same download destination", err)
	}
	if httpCalls != 0 {
		t.Fatalf("httpCalls = %d, want 0 before collision refusal", httpCalls)
	}
}

// TestETagClearedOn200WithoutETagAndInvalidatedOnSHAOrDiskMutation_19710 pins
// the #19710 review fixes:
//  1. HTTP 200 without an ETag header clears any previously cached ETag.
//  2. Changing ExpectedSHA256 invalidates the cached ETag.
//  3. Out-of-band on-disk mutation (size/mtime change) invalidates the ETag.
func TestETagClearedOn200WithoutETagAndInvalidatedOnSHAOrDiskMutation_19710(t *testing.T) {
	fixtures := handBuiltFixtures()
	bodyV1 := fixtures["country4_24"]
	bodyV2 := fixtures["country4_28"]
	sumV1 := sha256.Sum256(bodyV1)
	hexV1 := hex.EncodeToString(sumV1[:])
	sumV2 := sha256.Sum256(bodyV2)
	hexV2 := hex.EncodeToString(sumV2[:])

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	var seenIfNoneMatch []string
	var respETag string
	var respBody []byte
	httpDo = func(req *http.Request) (*http.Response, error) {
		seenIfNoneMatch = append(seenIfNoneMatch, req.Header.Get("If-None-Match"))
		hdr := make(http.Header)
		if respETag != "" {
			hdr.Set("ETag", respETag)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(respBody)),
		}, nil
	}

	dest := filepath.Join(t.TempDir(), "country.mmdb")
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath:  dest,
		AutoUpdate:     true,
		Provider:       ProviderCustom,
		URL:            "https://geo.example.com/c.mmdb",
		ExpectedSHA256: hexV1,
	}
	_ = mgr.ApplyConfig(cfg)

	// 1. First fetch returns ETag "v1".
	respETag = `"v1"`
	respBody = bodyV1
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("fetch 1: %v", err)
	}

	// 2. Second fetch sends If-None-Match "v1"; server returns 200 WITHOUT ETag -> must clear cached ETag.
	respETag = ""
	respBody = bodyV1
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("fetch 2: %v", err)
	}
	if seenIfNoneMatch[1] != `"v1"` {
		t.Fatalf("fetch 2 If-None-Match = %q, want \"v1\"", seenIfNoneMatch[1])
	}

	// 3. Third fetch must NOT send stale "v1" after 200-without-ETag cleared it; re-seed ETag "v2".
	respETag = `"v2"`
	respBody = bodyV1
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("fetch 3: %v", err)
	}
	if seenIfNoneMatch[2] != "" {
		t.Fatalf("fetch 3 sent stale ETag %q after HTTP 200 without ETag", seenIfNoneMatch[2])
	}

	// 4. Out-of-band on-disk mutation (touching file mtime + content) invalidates ETag "v2".
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(dest, future, future); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	respETag = `"v3"`
	respBody = bodyV1
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("fetch 4: %v", err)
	}
	if seenIfNoneMatch[3] != "" {
		t.Fatalf("fetch 4 sent stale ETag %q after out-of-band disk mutation", seenIfNoneMatch[3])
	}

	// 5. Changing ExpectedSHA256 invalidates ETag "v3".
	cfg.ExpectedSHA256 = hexV2
	_ = mgr.ApplyConfig(cfg)
	respETag = `"v4"`
	respBody = bodyV2
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("fetch 5: %v", err)
	}
	if seenIfNoneMatch[4] != "" {
		t.Fatalf("fetch 5 sent stale ETag %q after ExpectedSHA256 change", seenIfNoneMatch[4])
	}
}
