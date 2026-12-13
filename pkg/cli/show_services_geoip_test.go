package cli

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/geoip"
)

func TestFormatGeoIPStatusAndLookup_19584(t *testing.T) {
	st := geoip.Status{
		Configured:    true,
		Generation:    3,
		ReloadCount:   2,
		Countries:     249,
		ASNs:          115000,
		NetsCountryV4: 590000,
		NetsCountryV6: 210000,
		NetsASNV4:     520000,
		NetsASNV6:     180000,
		CountryDB: &geoip.Meta{
			Path:        "/var/lib/xpf/geoip/dbip-country-lite.mmdb",
			Type:        "DBIP-Country-Lite",
			Kind:        geoip.KindCountry,
			Build:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Nodes:       900000,
			IPVersion:   6,
			Attribution: "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0",
		},
		AutoUpdateEnabled: true,
		Provider:          "dbip",
		Interval:          24 * time.Hour,
		LastRefresh:       time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
		LastRefreshStatus: "ok",
	}
	out := formatGeoIPStatus(st)
	for _, want := range []string{
		"Generation:       3 (reloads: 2)",
		"DBIP-Country-Lite",
		"590000 IPv4, 210000 IPv6 (249 countries)",
		"Auto-update:      enabled (provider=dbip, interval=24h0m0s)",
		"Last refresh:     2026-12-13 12:00:00 UTC (ok)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("formatGeoIPStatus missing %q in:\n%s", want, out)
		}
	}

	cc, _ := geoip.ParseCountry("US")
	lr := geoip.LookupResult{
		IP:           netip.MustParseAddr("1.1.1.1"),
		Country:      cc,
		ASN:          13335,
		ASOrg:        "Cloudflare, Inc.",
		CountryNet:   netip.MustParsePrefix("1.1.1.0/24"),
		ASNNet:       netip.MustParsePrefix("1.1.1.0/24"),
		FoundCountry: true,
		FoundASN:     true,
	}
	lout := formatGeoIPLookup(lr)
	for _, want := range []string{
		"GeoIP Lookup: 1.1.1.1",
		"Country: US (prefix 1.1.1.0/24)",
		"ASN:     AS13335 (Cloudflare, Inc.) (prefix 1.1.1.0/24)",
	} {
		if !strings.Contains(lout, want) {
			t.Errorf("formatGeoIPLookup missing %q in:\n%s", want, lout)
		}
	}
}

func TestShowServicesGeoIPOperationalGate_19584(t *testing.T) {
	for _, valid := range [][]string{
		{"show", "services", "geoip", "status"},
		{"show", "services", "geoip", "lookup", "1.1.1.1"},
		{"show", "services", "geoip", "lookup", "2001:db8::1"},
	} {
		if err := cmdtree.ValidateOperationalGate(valid); err != nil {
			t.Errorf("ValidateOperationalGate(%v) returned error: %v", valid, err)
		}
	}
	for _, invalid := range [][]string{
		{"show", "services", "geoip", "bogus"},
		{"show", "services", "geoip", "status", "extra"},
	} {
		if err := cmdtree.ValidateOperationalGate(invalid); err == nil {
			t.Errorf("ValidateOperationalGate(%v) succeeded, want error", invalid)
		}
	}
	c := &CLI{}
	if err := c.handleShowServicesGeoIP([]string{"lookup", "not-an-ip"}); err == nil {
		t.Error("handleShowServicesGeoIP(lookup not-an-ip) succeeded, want invalid IP error")
	}
}
