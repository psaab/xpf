package geoip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPartialDownloadFailureRetainsErrorStatusAfterReload_19711 pins #19711:
// When one product downloads new bytes while the companion product fails (and
// an older file for the failing product remains readable on disk), RefreshNow
// must load the successfully updated product AND publish LastRefreshStatus =
// "partial" with a non-empty LastError in both directions (country-changes /
// ASN-fails and ASN-changes / country-fails), clearing only after a subsequent
// clean refresh.
func TestPartialDownloadFailureRetainsErrorStatusAfterReload_19711(t *testing.T) {
	countryV1 := mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeCountryRec("US"),
	})
	countryV2 := mmBuildRS("DBIP-Country-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeCountryRec("DE"),
	})
	asnV1 := mmBuildRS("DBIP-ASN-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeASNRec(13335, "Cloudflare"),
	})
	asnV2 := mmBuildRS("DBIP-ASN-Lite", 4, 24, map[string][]byte{
		"1.1.1.0/24": makeASNRec(64512, "ExampleAS"),
	})

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	dir := t.TempDir()
	cPath := filepath.Join(dir, "country.mmdb")
	aPath := filepath.Join(dir, "asn.mmdb")

	curCountry := countryV1
	curASN := asnV1
	failCountry := false
	failASN := false

	httpDo = func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/country.mmdb" {
			if failCountry {
				return nil, errors.New("country upstream 503")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(curCountry)),
			}, nil
		}
		if failASN {
			return nil, errors.New("asn upstream 503")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(curASN)),
		}, nil
	}

	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: cPath,
		ASNDBPath:     aPath,
		AutoUpdate:    true,
		Provider:      ProviderCustom,
		URL:           "https://geoip.example.com/country.mmdb",
		ASNURL:        "https://geoip.example.com/asn.mmdb",
		Interval:      24 * time.Hour,
	}
	_ = mgr.ApplyConfig(cfg)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("initial RefreshNow: %v", err)
	}
	ip := netip.MustParseAddr("1.1.1.1")
	if r := mgr.Lookup(ip); r.Country.String() != "US" || r.ASN != 13335 {
		t.Fatalf("initial lookup = %+v, want US/13335", r)
	}

	// Direction 1: Country updates (US -> DE), ASN fails (keeps 13335 on disk).
	curCountry = countryV2
	failASN = true
	if err := mgr.RefreshNow(context.Background()); err == nil {
		t.Fatal("expected partial refresh error when ASN failed")
	}
	if r := mgr.Lookup(ip); r.Country.String() != "DE" || r.ASN != 13335 {
		t.Fatalf("direction 1 lookup = %+v, want DE/13335 (updated country + retained ASN)", r)
	}
	st := mgr.Status()
	if st.LastRefreshStatus != "partial" || !strings.Contains(st.LastError, "asn upstream 503") {
		t.Fatalf("direction 1 status = %q err=%q, want partial + asn error", st.LastRefreshStatus, st.LastError)
	}

	// Direction 2: ASN updates (13335 -> 64512), Country fails (keeps DE on disk).
	failASN = false
	failCountry = true
	curASN = asnV2
	if err := mgr.RefreshNow(context.Background()); err == nil {
		t.Fatal("expected partial refresh error when country failed")
	}
	if r := mgr.Lookup(ip); r.Country.String() != "DE" || r.ASN != 64512 {
		t.Fatalf("direction 2 lookup = %+v, want DE/64512 (retained country + updated ASN)", r)
	}
	st = mgr.Status()
	if st.LastRefreshStatus != "partial" || !strings.Contains(st.LastError, "country upstream 503") {
		t.Fatalf("direction 2 status = %q err=%q, want partial + country error", st.LastRefreshStatus, st.LastError)
	}

	// Recovery: both succeed -> clears LastError and restores healthy status.
	failCountry = false
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("recovery RefreshNow: %v", err)
	}
	st = mgr.Status()
	if (st.LastRefreshStatus != "ok" && st.LastRefreshStatus != "up-to-date") || st.LastError != "" {
		t.Fatalf("recovery status = %q err=%q, want ok/up-to-date with empty err", st.LastRefreshStatus, st.LastError)
	}
}
