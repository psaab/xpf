package geoip

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func atomicWriteFile20720(t *testing.T, dest string, data []byte) {
	t.Helper()
	tmp := dest + ".replace.tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		t.Fatalf("rename tmp: %v", err)
	}
}

func TestConditional304WithInFlightFileReplacementReconciles20720(t *testing.T) {
	countryA := mmBuildRS("GeoLite2-Country", 4, 24, map[string][]byte{
		"198.51.100.0/24": mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("US"))),
	})
	countryB := mmBuildRS("GeoLite2-Country", 4, 24, map[string][]byte{
		"198.51.100.0/24": mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("DE"))),
	})
	asnA := mmBuildRS("GeoLite2-ASN", 4, 24, map[string][]byte{
		"198.51.100.0/24": makeASNRec(64501, "AlphaNet"),
	})
	asnB := mmBuildRS("GeoLite2-ASN", 4, 24, map[string][]byte{
		"198.51.100.0/24": makeASNRec(64502, "BetaNet"),
	})

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	dir := t.TempDir()
	countryDest := filepath.Join(dir, "country.mmdb")
	asnDest := filepath.Join(dir, "asn.mmdb")

	// Control + mid-flight replacement for both Country and ASN.
	var phase int
	var seenCountryINM, seenASNINM []string
	httpDo = func(req *http.Request) (*http.Response, error) {
		isASN := req.URL.Path == "/asn.mmdb"
		inm := req.Header.Get("If-None-Match")
		if isASN {
			seenASNINM = append(seenASNINM, inm)
		} else {
			seenCountryINM = append(seenCountryINM, inm)
		}
		switch phase {
		case 0:
			// Initial seed download with ETag "etag-A".
			body := countryA
			if isASN {
				body = asnA
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": []string{`"etag-A"`}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		case 1:
			// Unchanged-file 304 control.
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		case 2:
			// Replace destination atomically WHILE the conditional request is
			// in flight, then answer 304 for the old validator.
			if isASN {
				atomicWriteFile20720(t, asnDest, asnB)
			} else {
				atomicWriteFile20720(t, countryDest, countryB)
			}
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		default:
			// Subsequent refresh must be unconditional (no stale "etag-A").
			body := countryB
			if isASN {
				body = asnB
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": []string{`"etag-B"`}},
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(nil)
	mgr.nowFn = func() time.Time { return now }
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: countryDest,
		ASNDBPath:     asnDest,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geo.example.com/country.mmdb",
		ASNURL:        "https://geo.example.com/asn.mmdb",
	}
	_ = mgr.ApplyConfig(cfg)

	// Phase 0: initial load of A.
	phase = 0
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 0 refresh: %v", err)
	}
	gen0 := mgr.Snapshot().Generation
	probeIP := netip.MustParseAddr("198.51.100.1")
	if got := mgr.Lookup(probeIP); got.Country.String() != "US" || got.ASN != 64501 {
		t.Fatalf("phase 0 lookup = %+v, want US/64501", got)
	}

	// Phase 1: unchanged-file 304 control must keep ETag without a generation bump.
	phase = 1
	now = now.Add(time.Hour)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 1 refresh: %v", err)
	}
	if seenCountryINM[1] != `"etag-A"` || seenASNINM[1] != `"etag-A"` {
		t.Fatalf("phase 1 If-None-Match = (%q, %q), want \"etag-A\"", seenCountryINM[1], seenASNINM[1])
	}
	if mgr.Snapshot().Generation != gen0 {
		t.Fatalf("unchanged-file 304 bumped generation %d -> %d", gen0, mgr.Snapshot().Generation)
	}

	// Phase 2: file replaced mid-flight during conditional 304.
	// Manager must reload replacement B into memory AND drop stale "etag-A".
	phase = 2
	now = now.Add(time.Hour)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 2 refresh: %v", err)
	}
	if seenCountryINM[2] != `"etag-A"` || seenASNINM[2] != `"etag-A"` {
		t.Fatalf("phase 2 If-None-Match = (%q, %q), want \"etag-A\"", seenCountryINM[2], seenASNINM[2])
	}
	if got := mgr.Lookup(probeIP); got.Country.String() != "DE" || got.ASN != 64502 {
		t.Fatalf("after in-flight replacement + 304, lookup = %+v, want DE/64502 (reconciled)", got)
	}
	if mgr.Snapshot().Generation <= gen0 {
		t.Fatalf("expected generation bump on replacement reload, got %d <= %d", mgr.Snapshot().Generation, gen0)
	}

	// Phase 3: next refresh must NOT send stale "etag-A" paired with B.
	phase = 3
	now = now.Add(time.Hour)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 3 refresh: %v", err)
	}
	if seenCountryINM[3] != "" || seenASNINM[3] != "" {
		t.Fatalf("phase 3 sent stale ETag after in-flight replacement: country=%q asn=%q", seenCountryINM[3], seenASNINM[3])
	}
}

func TestIdenticalSHA200WithMidFlightReplacementDropsValidator20720(t *testing.T) {
	countryA := mmBuildRS("GeoLite2-Country", 4, 24, map[string][]byte{
		"198.51.100.0/24": mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("US"))),
	})
	countryB := mmBuildRS("GeoLite2-Country", 4, 24, map[string][]byte{
		"198.51.100.0/24": mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr("DE"))),
	})

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	dir := t.TempDir()
	countryDest := filepath.Join(dir, "country.mmdb")

	var phase int
	var seenINM []string
	httpDo = func(req *http.Request) (*http.Response, error) {
		seenINM = append(seenINM, req.Header.Get("If-None-Match"))
		switch phase {
		case 0:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": []string{`"etag-A"`}},
				Body:       io.NopCloser(bytes.NewReader(countryA)),
			}, nil
		case 1:
			// Replace destination atomically with B mid-flight while server
			// answers HTTP 200 OK with B's identical bytes (triggering
			// NotModified=true via identical SHA-256 inside Download).
			atomicWriteFile20720(t, countryDest, countryB)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": []string{`"etag-B-stale"`}},
				Body:       io.NopCloser(bytes.NewReader(countryB)),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Etag": []string{`"etag-C"`}},
				Body:       io.NopCloser(bytes.NewReader(countryB)),
			}, nil
		}
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(nil)
	mgr.nowFn = func() time.Time { return now }
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: countryDest,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geo.example.com/country.mmdb",
	}
	_ = mgr.ApplyConfig(cfg)

	phase = 0
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 0 refresh: %v", err)
	}
	probeIP := netip.MustParseAddr("198.51.100.1")
	if got := mgr.Lookup(probeIP); got.Country.String() != "US" {
		t.Fatalf("phase 0 lookup = %+v, want US", got)
	}

	// Phase 1: mid-flight replacement + HTTP 200 identical-SHA -> must reload B
	// AND drop the validator rather than binding it to a mismatched stamp.
	phase = 1
	now = now.Add(time.Hour)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 1 refresh: %v", err)
	}
	if got := mgr.Lookup(probeIP); got.Country.String() != "DE" {
		t.Fatalf("phase 1 lookup = %+v, want DE after reconciliation", got)
	}

	// Phase 2: next refresh must be unconditional (no bound validator from mismatched stamp).
	phase = 2
	now = now.Add(time.Hour)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("phase 2 refresh: %v", err)
	}
	if seenINM[2] != "" {
		t.Fatalf("phase 2 sent stale ETag %q after identical-SHA 200 mid-flight replacement", seenINM[2])
	}
}
