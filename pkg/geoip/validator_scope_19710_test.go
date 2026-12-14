package geoip

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDownloadDestinationMigrationInvalidatesETagAndFetches_19710 pins #19710:
// After a successful provider update with an ETag, migrating the destination
// path to a fresh directory must invalidate the old validator and fetch
// unconditionally so the new path is installed on disk; additionally, a direct
// Download with a stale ETag to a missing destination must not send
// If-None-Match or accept 304 without a local file.
func TestDownloadDestinationMigrationInvalidatesETagAndFetches_19710(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryBytes := fixtures["country4_24"]

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	var sawIfNoneMatch []string
	httpDo = func(req *http.Request) (*http.Response, error) {
		inm := req.Header.Get("If-None-Match")
		sawIfNoneMatch = append(sawIfNoneMatch, inm)
		hdr := make(http.Header)
		hdr.Set("ETag", `"etag-v1"`)
		if inm == `"etag-v1"` {
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     hdr,
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(countryBytes)),
		}, nil
	}

	dir1 := t.TempDir()
	dir2 := t.TempDir()
	dest1 := filepath.Join(dir1, "country.mmdb")
	dest2 := filepath.Join(dir2, "country.mmdb")

	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	cfg1 := ManagerConfig{
		CountryDBPath: dest1,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geoip.example.com/country.mmdb",
		Interval:      24 * time.Hour,
	}
	_ = mgr.ApplyConfig(cfg1)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("first RefreshNow to dest1: %v", err)
	}
	if _, err := os.Stat(dest1); err != nil {
		t.Fatalf("dest1 not created: %v", err)
	}

	// Second refresh to same dest1 SHOULD send If-None-Match and get 304.
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("second RefreshNow to dest1: %v", err)
	}
	if len(sawIfNoneMatch) != 2 || sawIfNoneMatch[1] != `"etag-v1"` {
		t.Fatalf("expected conditional request on same dest1, got %v", sawIfNoneMatch)
	}

	// Migrate destination to fresh directory dest2 (same URL & ETag).
	cfg2 := cfg1
	cfg2.CountryDBPath = dest2
	_ = mgr.ApplyConfig(cfg2)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("RefreshNow after migration to dest2: %v", err)
	}
	if len(sawIfNoneMatch) != 3 || sawIfNoneMatch[2] != "" {
		t.Fatalf("expected unconditional GET after path migration, saw If-None-Match=%q", sawIfNoneMatch[len(sawIfNoneMatch)-1])
	}
	if _, err := os.Stat(dest2); err != nil {
		t.Fatalf("migrated destination dest2 was not installed on disk: %v", err)
	}

	// Direct Download with ETag when destination file is missing must omit
	// If-None-Match and refuse a forced 304.
	missingDest := filepath.Join(t.TempDir(), "missing.mmdb")
	httpDo = func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("If-None-Match") != "" {
			t.Errorf("Download sent If-None-Match for missing dest %s", missingDest)
		}
		return &http.Response{
			StatusCode: http.StatusNotModified,
			Body:       io.NopCloser(bytes.NewReader(nil)),
		}, nil
	}
	if _, err := Download(context.Background(), DownloadRequest{
		Provider: ProviderCustom,
		URL:      "https://geoip.example.com/country.mmdb",
		Dest:     missingDest,
		ETag:     `"etag-v1"`,
	}); err == nil {
		t.Fatal("Download accepted 304 Not Modified when destination file does not exist")
	}
}
