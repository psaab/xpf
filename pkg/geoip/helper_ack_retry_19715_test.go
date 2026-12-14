package geoip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// TestUnchangedRefreshRetriesUnacknowledgedHelperPush_19715 pins #19715:
// When a fresh GeoIP generation loads locally but the helper's update_geoip
// RPC fails, a subsequent RefreshNow with unchanged provider bytes (HTTP 304)
// must automatically retry pushing the unacknowledged snapshot and advance
// AcknowledgedGeneration on success without requiring reconfiguration.
func TestUnchangedRefreshRetriesUnacknowledgedHelperPush_19715(t *testing.T) {
	fixtures := handBuiltFixtures()
	countryBytes := fixtures["country4_24"]

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	httpDo = func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		hdr.Set("ETag", `"v1"`)
		if req.Header.Get("If-None-Match") == `"v1"` {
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

	var pushCalls int
	failNext := true
	mgr := NewManager(nil)
	mgr.SetOnUpdateChecked(func(snap *TableSnapshot) error {
		pushCalls++
		if failNext {
			failNext = false
			return errors.New("helper busy")
		}
		return nil
	})
	t.Cleanup(mgr.Close)

	dest := filepath.Join(t.TempDir(), "country.mmdb")
	_ = mgr.ApplyConfig(ManagerConfig{
		CountryDBPath: dest,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geoip.example.com/country.mmdb",
		Interval:      time.Hour,
	})

	// 1. Initial download loads locally (gen=1), helper push fails -> ackedGen stays 0.
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("initial RefreshNow: %v", err)
	}
	if mgr.Status().Generation != 1 || mgr.AcknowledgedGeneration() != 0 {
		t.Fatalf("after failed push: gen=%d acked=%d, want 1/0", mgr.Status().Generation, mgr.AcknowledgedGeneration())
	}
	if pushCalls != 1 {
		t.Fatalf("pushCalls = %d, want 1", pushCalls)
	}

	// 2. Unchanged HTTP 304 refresh retries pushing gen=1 and advances ackedGen to 1.
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("unchanged retry RefreshNow: %v", err)
	}
	if mgr.AcknowledgedGeneration() != 1 || pushCalls != 2 {
		t.Fatalf("after unchanged retry: acked=%d pushCalls=%d, want 1/2", mgr.AcknowledgedGeneration(), pushCalls)
	}

	// 3. Subsequent unchanged HTTP 304 refresh does NOT re-push once already acknowledged.
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("settled RefreshNow: %v", err)
	}
	if pushCalls != 2 {
		t.Fatalf("settled unchanged refresh re-pushed: pushCalls=%d, want 2", pushCalls)
	}
}
