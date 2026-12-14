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

// TestIPinfoDownloadRejectsSingleKindBeforeRename_19713 pins #19713:
// IPinfo combined mode must reject both country-only and ASN-only MMDB
// downloads BEFORE os.Rename, preserving the prior combined file on disk and
// live country+ASN lookups, while still installing a valid KindBoth update.
func TestIPinfoDownloadRejectsSingleKindBeforeRename_19713(t *testing.T) {
	fixtures := handBuiltFixtures()
	combinedV1 := fixtures["ipinfo6_24"]
	combinedV2 := mmBuildRS("ipinfo_lite.mmdb", 6, 24, map[string][]byte{
		"::8.8.8.0/120": makeIPinfoRec("US", "AS15169", "Google LLC"),
		"2001:db8::/32": makeIPinfoRec("DE", "AS64501", "Updated Net"),
	})
	countryOnly := fixtures["country4_24"]
	asnOnly := fixtures["asn4_24"]

	origDo := httpDo
	t.Cleanup(func() { httpDo = origDo })

	payload := combinedV1
	httpDo = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(payload)),
		}, nil
	}

	dest := filepath.Join(t.TempDir(), "ipinfo-lite.mmdb")
	mgr := NewManager(nil)
	t.Cleanup(mgr.Close)

	cfg := ManagerConfig{
		CountryDBPath: dest,
		AutoUpdate:    true,
		Provider:      ProviderIPinfo,
		URL:           "https://geoip.example.com/ipinfo.mmdb",
		Interval:      24 * time.Hour,
	}
	_ = mgr.ApplyConfig(cfg)
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("initial combined IPinfo RefreshNow: %v", err)
	}
	v6IP := netip.MustParseAddr("2001:db8::1")
	if r := mgr.Lookup(v6IP); r.Country.String() != "NL" || r.ASN != 64500 {
		t.Fatalf("initial lookup = %+v, want NL/64500", r)
	}
	origDiskBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read initial dest: %v", err)
	}

	// 1. Country-only replacement must be rejected before rename; disk and memory intact.
	payload = countryOnly
	if err := mgr.RefreshNow(context.Background()); err == nil {
		t.Fatal("IPinfo accepted country-only MMDB, want KindBoth rejection")
	}
	if curBytes, _ := os.ReadFile(dest); !bytes.Equal(curBytes, origDiskBytes) {
		t.Fatal("country-only IPinfo download overwrote durable combined file on disk")
	}
	if r := mgr.Lookup(v6IP); r.Country.String() != "NL" || r.ASN != 64500 {
		t.Fatalf("lookup corrupted after country-only rejection: %+v", r)
	}

	// 2. ASN-only replacement must be rejected before rename; disk and memory intact.
	payload = asnOnly
	if err := mgr.RefreshNow(context.Background()); err == nil {
		t.Fatal("IPinfo accepted ASN-only MMDB, want KindBoth rejection")
	}
	if curBytes, _ := os.ReadFile(dest); !bytes.Equal(curBytes, origDiskBytes) {
		t.Fatal("ASN-only IPinfo download overwrote durable combined file on disk")
	}
	if r := mgr.Lookup(v6IP); r.Country.String() != "NL" || r.ASN != 64500 {
		t.Fatalf("lookup corrupted after ASN-only rejection: %+v", r)
	}

	// 3. Valid KindBoth update installs and reloads cleanly.
	payload = combinedV2
	if err := mgr.RefreshNow(context.Background()); err != nil {
		t.Fatalf("valid KindBoth IPinfo update failed: %v", err)
	}
	if r := mgr.Lookup(v6IP); r.Country.String() != "DE" || r.ASN != 64501 {
		t.Fatalf("updated combined lookup = %+v, want DE/64501", r)
	}
}
