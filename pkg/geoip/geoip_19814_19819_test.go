package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// TestIntervalOnlyLegacyConfigDiagnosesAndDBIPPlans_19814 pins #19814:
//   - reapplying a legacy interval-only runtime ManagerConfig (AutoUpdate=true,
//     empty Provider/URL/ASNURL) records an error and returns an error instead
//     of silently scheduling a no-op refresh timer
//   - RefreshNow on that config also records and returns the diagnostic error
//   - an explicit DB-IP schedule with the same interval starts its timer and
//     attempts both country and ASN downloads on a controlled tick
func TestIntervalOnlyLegacyConfigDiagnosesAndDBIPPlans_19814(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryGz := gzipBytes(t, fixtures["country4_24"])
	asnGz := gzipBytes(t, fixtures["asn4_24"])

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	var mu sync.Mutex
	var requestedURLs []string
	fetched := make(chan struct{}, 4)
	httpDo = func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		requestedURLs = append(requestedURLs, req.URL.String())
		n := len(requestedURLs)
		mu.Unlock()
		var body []byte
		if strings.Contains(req.URL.Path, "asn") {
			body = asnGz
		} else {
			body = countryGz
		}
		if n >= 2 {
			select {
			case fetched <- struct{}{}:
			default:
			}
		}
		hdr := make(http.Header)
		hdr.Set("ETag", `"dbip-1"`)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	}

	ct := &controllableTicker{now: time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC)}
	mgr := NewManager(nil)
	mgr.newTicker = ct.factory
	mgr.nowFn = func() time.Time { return time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(mgr.Close)

	// 1. Legacy interval-only config must diagnose immediately and NOT schedule a no-op loop.
	legacyCfg := ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Interval:   10 * time.Minute,
	}
	if err := mgr.ApplyConfig(legacyCfg); err == nil || !strings.Contains(err.Error(), "requires a provider") {
		t.Fatalf("ApplyConfig(interval-only) error = %v, want missing provider error", err)
	}
	st := mgr.Status()
	if st.AutoUpdateEnabled {
		t.Fatalf("AutoUpdateEnabled = true for invalid interval-only config, want false")
	}
	if st.LastRefreshStatus != "error" || !strings.Contains(st.LastError, "requires a provider") {
		t.Fatalf("Status after invalid ApplyConfig = %q / %q, want error diagnostic", st.LastRefreshStatus, st.LastError)
	}
	ct.mu.Lock()
	createdInvalid := ct.created
	ct.mu.Unlock()
	if createdInvalid != 0 {
		t.Fatalf("invalid interval-only config started %d ticker(s), want 0", createdInvalid)
	}

	if err := mgr.RefreshNow(context.Background()); err == nil || !strings.Contains(err.Error(), "requires a provider") {
		t.Fatalf("RefreshNow(interval-only) error = %v, want missing provider error", err)
	}

	// 2. Explicit DB-IP with the same 10-minute interval schedules and attempts requests.
	dbipCfg := ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Provider:   ProviderDBIP,
		Interval:   10 * time.Minute,
	}
	if err := mgr.ApplyConfig(dbipCfg); err != nil {
		t.Fatalf("ApplyConfig(dbip) failed: %v", err)
	}
	if !mgr.Status().AutoUpdateEnabled {
		t.Fatal("AutoUpdateEnabled = false for valid DB-IP schedule, want true")
	}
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
	ct.advance(10 * time.Minute)
	select {
	case <-fetched:
	case <-time.After(2 * time.Second):
		t.Fatal("explicit DB-IP schedule did not execute refresh requests on tick")
	}
	mu.Lock()
	gotURLs := append([]string(nil), requestedURLs...)
	mu.Unlock()
	if len(gotURLs) < 2 || !strings.Contains(gotURLs[0], "dbip-country-lite-2026-02") || !strings.Contains(gotURLs[1], "dbip-asn-lite-2026-02") {
		t.Fatalf("DB-IP tick URLs = %v, want country+asn 2026-02 requests", gotURLs)
	}
}

// TestMonthlyDBIPValidatorScopedByEffectiveURLAndFallback_19817 pins #19817:
//   - cached ETags are scoped to the effective monthly URL, not empty cfg.URL
//   - advancing across a calendar month sends an unconditional GET to the new
//     monthly URL even when the server reuses the same opaque ETag across months
//   - repeating within the same month sends If-None-Match and accepts 304
//   - 404 fallback sends If-None-Match ONLY when the fallback monthly URL
//     matches the installed validator's effective URL, and is unconditional
//     when the fallback targets a different month
func TestMonthlyDBIPValidatorScopedByEffectiveURLAndFallback_19817(t *testing.T) {
	janCountry := mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeCountryRec("US"),
	})
	febCountry := mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeCountryRec("DE"),
	})
	aprCountry := mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeCountryRec("JP"),
	})
	asnDB := mmBuildRS("DBIP-ASN-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeASNRec(13335, "Cloudflare"),
	})

	bodies := map[string][]byte{
		"https://download.db-ip.com/free/dbip-country-lite-2026-01.mmdb.gz": gzipBytes(t, janCountry),
		"https://download.db-ip.com/free/dbip-country-lite-2026-02.mmdb.gz": gzipBytes(t, febCountry),
		"https://download.db-ip.com/free/dbip-country-lite-2026-04.mmdb.gz": gzipBytes(t, aprCountry),
		"https://download.db-ip.com/free/dbip-asn-lite-2026-01.mmdb.gz":     gzipBytes(t, asnDB),
		"https://download.db-ip.com/free/dbip-asn-lite-2026-02.mmdb.gz":     gzipBytes(t, asnDB),
		"https://download.db-ip.com/free/dbip-asn-lite-2026-04.mmdb.gz":     gzipBytes(t, asnDB),
	}

	const sharedOpaqueETag = `"opaque-same-etag"`
	type reqRec struct {
		url string
		inm string
	}
	var log []reqRec

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	httpDo = func(req *http.Request) (*http.Response, error) {
		u := req.URL.String()
		inm := req.Header.Get("If-None-Match")
		log = append(log, reqRec{url: u, inm: inm})
		body, ok := bodies[u]
		if !ok {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}
		hdr := make(http.Header)
		hdr.Set("ETag", sharedOpaqueETag)
		if inm == sharedOpaqueETag {
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	}

	var curTimeMu sync.Mutex
	curTime := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	setNow := func(ts time.Time) {
		curTimeMu.Lock()
		curTime = ts
		curTimeMu.Unlock()
	}
	mgr := NewManager(nil)
	mgr.nowFn = func() time.Time {
		curTimeMu.Lock()
		defer curTimeMu.Unlock()
		return curTime
	}
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		StateDir:   t.TempDir(),
		AutoUpdate: true,
		Provider:   ProviderDBIP,
		Interval:   24 * time.Hour,
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// 1. Jan 2026 initial fetch -> unconditional, installs US.
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("Jan fetch 1: %v", err)
	}
	if r := mgr.Lookup(netip.MustParseAddr("1.1.1.1")); r.Country.String() != "US" {
		t.Fatalf("Jan country = %s, want US", r.Country)
	}

	// 2. Jan 2026 repeat -> conditional with sharedOpaqueETag, gets 304.
	log = nil
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("Jan fetch 2: %v", err)
	}
	if len(log) != 2 || log[0].inm != sharedOpaqueETag || log[1].inm != sharedOpaqueETag {
		t.Fatalf("Jan repeat requests = %+v, want conditional If-None-Match=%s", log, sharedOpaqueETag)
	}

	// 3. Rollover to Feb 2026: MUST send unconditional GET (no If-None-Match)
	//    even though Feb uses the exact same opaque ETag, and install DE!
	setNow(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	log = nil
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("Feb fetch 1: %v", err)
	}
	if len(log) != 2 || log[0].inm != "" || log[1].inm != "" {
		t.Fatalf("Feb rollover sent stale ETag: %+v, want empty If-None-Match", log)
	}
	if r := mgr.Lookup(netip.MustParseAddr("1.1.1.1")); r.Country.String() != "DE" {
		t.Fatalf("Feb country = %s, want DE (stale Jan DB retained!)", r.Country)
	}

	// 4. Repeat in Feb 2026 -> conditional GET for Feb URL succeeds with 304.
	log = nil
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("Feb fetch 2: %v", err)
	}
	if len(log) != 2 || log[0].inm != sharedOpaqueETag || log[1].inm != sharedOpaqueETag {
		t.Fatalf("Feb repeat requests = %+v, want conditional If-None-Match", log)
	}

	// 5. Rollover to Mar 2026 where Mar returns 404 -> falls back to Feb:
	//    Mar attempt MUST be unconditional; Feb fallback matches installed URL so may be conditional.
	setNow(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC))
	log = nil
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("Mar 404->Feb fallback: %v", err)
	}
	if len(log) != 4 {
		t.Fatalf("expected 4 requests (2x 404 + 2x fallback), got %+v", log)
	}
	if !strings.Contains(log[0].url, "2026-03") || log[0].inm != "" {
		t.Fatalf("Mar country primary = %+v, want unconditional 2026-03", log[0])
	}
	if !strings.Contains(log[1].url, "2026-02") || log[1].inm != sharedOpaqueETag {
		t.Fatalf("Feb country fallback = %+v, want conditional 2026-02", log[1])
	}

	// 6. Jump to May 2026 where May returns 404 -> falls back to Apr (NOT installed Feb!):
	//    BOTH May primary AND Apr fallback MUST be unconditional, installing JP!
	setNow(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC))
	log = nil
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("May 404->Apr fallback: %v", err)
	}
	for i, r := range log {
		if r.inm != "" {
			t.Fatalf("May->Apr request[%d] = %+v sent stale Feb ETag, want unconditional", i, r)
		}
	}
	if r := mgr.Lookup(netip.MustParseAddr("1.1.1.1")); r.Country.String() != "JP" {
		t.Fatalf("Apr fallback country = %s, want JP", r.Country)
	}
}

// TestClearConfigReportsPushFailureAndConverges_19818 pins #19818:
//   - clearing previously loaded GeoIP databases routes through the same
//     checked dispatch outcome handling as reloads: a real push error is
//     returned by ApplyConfig and records LastRefreshStatus="partial" with
//     LastError, while retaining the pending empty generation for replay
//   - ErrSyncDeferred remains non-fatal while leaving AcknowledgedGeneration behind
//   - a subsequent retry that succeeds converges AcknowledgedGeneration and
//     clears partial/error status
func TestClearConfigReportsPushFailureAndConverges_19818(t *testing.T) {
	fixtures := handBuiltFixtures()
	cPath := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(cPath, fixtures["country4_24"], 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var pushErr error
	var pushed []*TableSnapshot
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)
	mgr.SetOnUpdateChecked(func(s *TableSnapshot) error {
		pushed = append(pushed, s)
		return pushErr
	})

	// 1. Load initial DB -> gen 1, acked 1.
	if err := mgr.ApplyConfig(ManagerConfig{CountryDBPath: cPath}); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}
	if st := mgr.Status(); st.Generation != 1 || st.AcknowledgedGeneration != 1 || st.NetsCountryV4 == 0 {
		t.Fatalf("after initial load: %+v", st)
	}

	// 2. Clear config while helper push fails -> ApplyConfig MUST return error & mark partial.
	pushErr = errors.New("helper control socket broken")
	err := mgr.ApplyConfig(ManagerConfig{})
	if err == nil || !strings.Contains(err.Error(), "helper control socket broken") {
		t.Fatalf("clear ApplyConfig with push error = %v, want helper error", err)
	}
	st := mgr.Status()
	if st.Generation != 2 || st.AcknowledgedGeneration != 1 {
		t.Fatalf("after failed clear: gen=%d acked=%d, want 2/1", st.Generation, st.AcknowledgedGeneration)
	}
	if st.LastRefreshStatus != "partial" || !strings.Contains(st.LastError, "helper control socket broken") {
		t.Fatalf("after failed clear: status=%q err=%q, want partial + error", st.LastRefreshStatus, st.LastError)
	}
	if st.HelperNetsCountryV4 == 0 || st.NetsCountryV4 != 0 {
		t.Fatalf("after failed clear: local=%d helper=%d, want local=0 helper>0", st.NetsCountryV4, st.HelperNetsCountryV4)
	}

	// 3. Retry clear while helper is deferred -> non-fatal nil return, acked still 1.
	pushErr = ErrSyncDeferred
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("clear ApplyConfig with ErrSyncDeferred = %v, want nil", err)
	}
	if ack := mgr.AcknowledgedGeneration(); ack != 1 {
		t.Fatalf("after deferred clear: acked=%d, want 1", ack)
	}

	// 4. Retry clear when helper accepts -> converges gen=2, acked=2, status=ok, empty snapshot delivered.
	pushErr = nil
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("clear retry ApplyConfig = %v, want nil", err)
	}
	st = mgr.Status()
	if st.Generation != 2 || st.AcknowledgedGeneration != 2 {
		t.Fatalf("after clear convergence: gen=%d acked=%d, want 2/2", st.Generation, st.AcknowledgedGeneration)
	}
	if st.LastRefreshStatus != "ok" || st.LastError != "" {
		t.Fatalf("after clear convergence: status=%q err=%q, want ok/empty", st.LastRefreshStatus, st.LastError)
	}
	if st.HelperNetsCountryV4 != 0 {
		t.Fatalf("after clear convergence: helper counts = %d, want 0", st.HelperNetsCountryV4)
	}
	last := pushed[len(pushed)-1]
	if last.Generation != 2 || len(last.CountryV4) != 0 || len(last.CountryV6) != 0 {
		t.Fatalf("last pushed snapshot = %+v, want empty gen 2", last)
	}

	// 5. Subsequent empty ApplyConfig once acknowledged is a pure no-op.
	before := len(pushed)
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("steady empty ApplyConfig = %v, want nil", err)
	}
	if len(pushed) != before {
		t.Fatalf("steady empty ApplyConfig re-pushed snapshot: %d -> %d", before, len(pushed))
	}
}
