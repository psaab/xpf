package grpcapi

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/geoip"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowServicesGeoIPSanitizesMMDBStrings20364 verifies that GeoIP status and
// lookup ShowText handlers escape terminal controls, newlines, and invalid
// UTF-8 in MMDB metadata (database_type, attribution, error) and ASN
// organization strings while keeping ordinary UTF-8 intact (#20364).
func TestShowServicesGeoIPSanitizesMMDBStrings20364(t *testing.T) {
	built := time.Unix(1_700_000_000, 0).UTC()
	usCountry, _ := geoip.ParseCountry("US")
	s := &Server{
		geoIPStatusFn: func() geoip.Status {
			return geoip.Status{
				Configured: true,
				Generation: 7,
				CountryDB: &geoip.Meta{
					Path:        "/var/lib/xpf/country.mmdb",
					Type:        "GeoLite2-Country\x1b[31m\nForged-Country",
					Build:       built,
					Nodes:       42,
					Attribution: "MaxMind\x1b]52;c;YQ==\x07",
				},
				ASNDB: &geoip.Meta{
					Path:        "/var/lib/xpf/asn.mmdb",
					Type:        "GeoLite2-ASN\x1b[2J\xff",
					Build:       built,
					Nodes:       99,
					Attribution: "ASN-Attr\x0doverwrite",
				},
				LastRefresh:       built,
				LastRefreshStatus: "ok\x1b[0m",
				LastError:         "http error\x1b[1m\nfake",
			}
		},
		geoIPLookupFn: func(ip netip.Addr) geoip.LookupResult {
			return geoip.LookupResult{
				IP:           ip,
				FoundCountry: true,
				Country:      usCountry,
				CountryNet:   netip.MustParsePrefix("203.0.113.0/24"),
				FoundASN:     true,
				ASN:          64512,
				ASOrg:        "Example\x1b]8;;https://evil\x07-München\nForged-Org\xfe",
				ASNNet:       netip.MustParsePrefix("203.0.113.0/24"),
			}
		},
	}

	statusResp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "services-geoip-status"})
	if err != nil {
		t.Fatalf("ShowText(services-geoip-status) error = %v", err)
	}
	statusOut := statusResp.GetOutput()
	if strings.ContainsAny(statusOut, "\x1b\x07\x0d") {
		t.Fatalf("raw control byte leaked into geoip-status output:\n%q", statusOut)
	}
	if strings.Contains(statusOut, "\nForged-Country") || strings.Contains(statusOut, "\nfake") {
		t.Fatalf("embedded newline forged a line in geoip-status output:\n%s", statusOut)
	}
	for _, want := range []string{
		`GeoLite2-Country\x1b[31m\x0aForged-Country`,
		`GeoLite2-ASN\x1b[2J\xff`,
		`MaxMind\x1b]52;c;YQ==\x07`,
		`ASN-Attr\x0doverwrite`,
		`http error\x1b[1m\x0afake`,
	} {
		if !strings.Contains(statusOut, want) {
			t.Errorf("geoip-status output missing %q:\n%s", want, statusOut)
		}
	}

	lookupResp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "services-geoip-lookup:203.0.113.10"})
	if err != nil {
		t.Fatalf("ShowText(services-geoip-lookup) error = %v", err)
	}
	lookupOut := lookupResp.GetOutput()
	if strings.ContainsAny(lookupOut, "\x1b\x07") {
		t.Fatalf("raw control byte leaked into geoip-lookup output:\n%q", lookupOut)
	}
	if strings.Contains(lookupOut, "\nForged-Org") {
		t.Fatalf("embedded newline forged a line in geoip-lookup output:\n%s", lookupOut)
	}
	wantOrg := `Example\x1b]8;;https://evil\x07-München\x0aForged-Org\xfe`
	if !strings.Contains(lookupOut, wantOrg) {
		t.Errorf("geoip-lookup output missing sanitized ASOrg %q:\n%s", wantOrg, lookupOut)
	}
}
