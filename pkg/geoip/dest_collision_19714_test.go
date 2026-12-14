package geoip

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRefreshNowRefusesCollidingDestinationsBeforeMutation_19714 pins #19714
// at runtime: when two independent downloads resolve to the same path,
// RefreshNow must fail before making any HTTP call or mutating the existing
// file on disk, while a combined local file at identical CountryDBPath/ASNDBPath
// continues to load both country and ASN capabilities.
func TestRefreshNowRefusesCollidingDestinationsBeforeMutation_19714(t *testing.T) {
	fixtures := handBuiltFixtures()
	combinedPath := writeFixture(t, "combined_19714", fixtures["ipinfo6_24"])
	origBytes, err := os.ReadFile(combinedPath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	// 1. Combined local file (no dual download) loads both country and ASN.
	mgrLocal := NewManager(nil)
	t.Cleanup(mgrLocal.Close)
	if err := mgrLocal.ApplyConfig(ManagerConfig{
		CountryDBPath: combinedPath,
		ASNDBPath:     combinedPath,
	}); err != nil {
		t.Fatalf("combined local ApplyConfig: %v", err)
	}
	v6IP := netip.MustParseAddr("2001:db8::1")
	if r := mgrLocal.Lookup(v6IP); !r.FoundCountry || !r.FoundASN {
		t.Fatalf("combined local lookup = %+v, want both country and ASN", r)
	}

	// 2. Dual download sharing the same path fails before any HTTP request or file mutation.
	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })
	var httpCalls atomic.Int32
	httpDo = func(req *http.Request) (*http.Response, error) {
		httpCalls.Add(1)
		return nil, nil
	}

	mgrDual := NewManager(nil)
	t.Cleanup(mgrDual.Close)
	_ = mgrDual.ApplyConfig(ManagerConfig{
		CountryDBPath: combinedPath,
		ASNDBPath:     filepath.Join(filepath.Dir(combinedPath), ".", filepath.Base(combinedPath)),
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geo.example.com/c.mmdb",
		ASNURL:        "https://geo.example.com/a.mmdb",
		Interval:      time.Hour,
	})
	err = mgrDual.RefreshNow(context.Background())
	if err == nil || !strings.Contains(err.Error(), "same download destination") {
		t.Fatalf("RefreshNow error = %v, want destination collision error", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on destination collision, got %d", httpCalls.Load())
	}
	if afterBytes, _ := os.ReadFile(combinedPath); !bytes.Equal(afterBytes, origBytes) {
		t.Fatal("existing local file was mutated on colliding download")
	}
}
