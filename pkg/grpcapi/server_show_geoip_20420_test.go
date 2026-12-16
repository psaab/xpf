package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/geoip"
)

// TestShowServicesGeoIPStatusPreservesDiagnosticAndMasksSecrets_20420 pins #20420
// on the remote gRPC renderer: HTTP 401 diagnostics remain visible while
// planted secrets and terminal escapes are scrubbed via geoip.FormatLastError.
func TestShowServicesGeoIPStatusPreservesDiagnosticAndMasksSecrets_20420(t *testing.T) {
	var buf strings.Builder
	s := &Server{
		geoIPStatusFn: func() geoip.Status {
			return geoip.Status{
				Configured:        true,
				LastRefreshStatus: "error",
				LastError:         "fetch https://acct:topsecret@download.maxmind.com/db?license_key=MYKEY123&token=TOK456: HTTP 401 Unauthorized\x1b[31m",
			}
		},
	}
	s.showServicesGeoIPStatus(nil, &buf)
	out := buf.String()
	if !strings.Contains(out, "HTTP 401 Unauthorized") {
		t.Fatalf("gRPC GeoIP status lost HTTP 401 cause:\n%s", out)
	}
	for _, leak := range []string{"topsecret", "MYKEY123", "TOK456", "\x1b"} {
		if strings.Contains(out, leak) {
			t.Fatalf("gRPC GeoIP status leaked %q:\n%s", leak, out)
		}
	}
}
