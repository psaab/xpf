package geoip

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// TestAutoUpdateRetainsAndLoadsDefaultStateDirAcrossReapplyRestartAnd304_19709
// pins #19709: an auto-update-only deployment (empty CountryDBPath/ASNDBPath,
// non-empty StateDir) must:
//  1. Survive unrelated ApplyConfig reapplies without wiping m.country/m.asn
//     or pushing an empty TableSnapshot to the dataplane.
//  2. Load retained default files from StateDir immediately on cold restart
//     without waiting for provider bytes to change.
//  3. Reload on-disk data even when RefreshNow receives HTTP 304 or HTTP 200
//     with identical bytes (NotModified=true) while in-memory state was empty.
//  4. Still clear tables and push an empty snapshot when GeoIP is removed.
func TestAutoUpdateRetainsAndLoadsDefaultStateDirAcrossReapplyRestartAnd304_19709(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryBytes := fixtures["country4_24"]
	asnBytes := fixtures["asn4_24"]
	stateDir := t.TempDir()

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	return304 := false
	httpDo = func(req *http.Request) (*http.Response, error) {
		if return304 {
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     http.Header{"ETag": []string{`"same"`}},
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}
		var body []byte
		if req.URL.Path == "/asn.mmdb" {
			body = asnBytes
		} else {
			body = countryBytes
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"ETag": []string{`"same"`}},
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	}

	autoCfg := ManagerConfig{
		StateDir:   stateDir,
		AutoUpdate: true,
		Provider:   ProviderCustom,
		URL:        "https://geoip.example.com/country.mmdb",
		ASNURL:     "https://geoip.example.com/asn.mmdb",
		Interval:   24 * time.Hour,
	}

	var pushed []*TableSnapshot
	mgr := NewManager(func(s *TableSnapshot) { pushed = append(pushed, s) })
	t.Cleanup(mgr.Close)

	// 1. Cold ApplyConfig before first download -> no error, no empty wipe.
	if err := mgr.ApplyConfig(autoCfg); err != nil {
		t.Fatalf("cold auto-only ApplyConfig: %v", err)
	}
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("initial RefreshNow: %v", err)
	}
	testIP := netip.MustParseAddr("1.1.1.1")
	res := mgr.Lookup(testIP)
	if !res.FoundCountry || !res.FoundASN {
		t.Fatalf("lookup after initial download = %+v, want both country and ASN", res)
	}
	genBefore := mgr.Status().Generation
	pushesBefore := len(pushed)

	// 2. Normal reapply with empty explicit DB paths MUST NOT wipe tables or push empty snapshot.
	if err := mgr.ApplyConfig(autoCfg); err != nil {
		t.Fatalf("reapply auto-only ApplyConfig: %v", err)
	}
	res = mgr.Lookup(testIP)
	if !res.FoundCountry || !res.FoundASN {
		t.Fatalf("lookup wiped after reapply: %+v", res)
	}
	if mgr.Status().Generation != genBefore || len(pushed) != pushesBefore {
		t.Fatalf("reapply caused snapshot churn: gen %d->%d pushes %d->%d",
			genBefore, mgr.Status().Generation, pushesBefore, len(pushed))
	}

	// 3. Cold restart (fresh Manager pointed at same StateDir) loads retained files immediately.
	var restartPushed []*TableSnapshot
	mgr2 := NewManager(func(s *TableSnapshot) { restartPushed = append(restartPushed, s) })
	t.Cleanup(mgr2.Close)
	if err := mgr2.ApplyConfig(autoCfg); err != nil {
		t.Fatalf("restart ApplyConfig: %v", err)
	}
	res2 := mgr2.Lookup(testIP)
	if !res2.FoundCountry || !res2.FoundASN {
		t.Fatalf("restart lookup missing retained StateDir DBs: %+v", res2)
	}
	if len(restartPushed) != 1 || len(restartPushed[0].CountryV4) == 0 || len(restartPushed[0].ASNV4) == 0 {
		t.Fatalf("restart did not push populated TableSnapshot: %+v", restartPushed)
	}

	// 4. Even if unloaded and provider returns identical 200 or 304, RefreshNow loads disk files.
	mgr3 := NewManager(nil)
	t.Cleanup(mgr3.Close)
	mgr3.mu.Lock()
	mgr3.cfg = autoCfg
	mgr3.mu.Unlock()
	if err := mgr3.RefreshNow(context.Background()); err != nil {
		t.Fatalf("identical-200 RefreshNow on unloaded manager: %v", err)
	}
	if r := mgr3.Lookup(testIP); !r.FoundCountry || !r.FoundASN {
		t.Fatalf("unloaded manager stayed empty after identical-200 NotModified: %+v", r)
	}

	return304 = true
	mgr4 := NewManager(nil)
	t.Cleanup(mgr4.Close)
	cDest, aDest := resolveAutoPaths(autoCfg)
	mgr4.mu.Lock()
	mgr4.cfg = autoCfg
	mgr4.countryETag = `"same"`
	mgr4.countryETagScope = etagScope{provider: autoCfg.Provider, url: autoCfg.URL, dest: cleanPathOrEmpty(cDest)}
	mgr4.countryETagStamp = statFileStamp(cDest)
	mgr4.asnETag = `"same"`
	mgr4.asnETagScope = etagScope{provider: autoCfg.Provider, url: autoCfg.ASNURL, dest: cleanPathOrEmpty(aDest)}
	mgr4.asnETagStamp = statFileStamp(aDest)
	mgr4.mu.Unlock()
	if err := mgr4.RefreshNow(context.Background()); err != nil {
		t.Fatalf("304 RefreshNow on unloaded manager: %v", err)
	}
	if r := mgr4.Lookup(testIP); !r.FoundCountry || !r.FoundASN {
		t.Fatalf("unloaded manager stayed empty after 304 NotModified: %+v", r)
	}

	// 5. Intentional removal (empty config, AutoUpdate=false) clears tables and pushes empty snapshot.
	if err := mgr.ApplyConfig(ManagerConfig{}); err != nil {
		t.Fatalf("clear ApplyConfig: %v", err)
	}
	if r := mgr.Lookup(testIP); r.FoundCountry || r.FoundASN {
		t.Fatalf("lookup still populated after GeoIP removal: %+v", r)
	}
	if len(pushed) != pushesBefore+1 || len(pushed[len(pushed)-1].CountryV4) != 0 {
		t.Fatalf("expected empty snapshot push on GeoIP removal, got %+v", pushed)
	}
}
