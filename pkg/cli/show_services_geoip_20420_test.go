package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/geoip"
)

// TestFormatGeoIPStatusPreservesDiagnosticAndMasksSecrets_20420 pins #20420:
// the local CLI renderer must preserve normal colon-bearing diagnostics such as
// "fetch download.maxmind.com: HTTP 401 Unauthorized" instead of collapsing
// them to "<redacted>", while still masking planted token/license_key/userinfo
// secrets and neutralizing terminal control sequences.
func TestFormatGeoIPStatusPreservesDiagnosticAndMasksSecrets_20420(t *testing.T) {
	out401 := formatGeoIPStatus(geoip.Status{
		Configured:        true,
		LastRefreshStatus: "error",
		LastError:         "fetch download.maxmind.com: HTTP 401 Unauthorized",
	})
	if !strings.Contains(out401, "fetch download.maxmind.com: HTTP 401 Unauthorized") {
		t.Fatalf("local CLI masked HTTP 401 diagnostic:\n%s", out401)
	}
	if strings.Contains(out401, "<redacted>") {
		t.Fatalf("local CLI unexpectedly collapsed free-text Last error to <redacted>:\n%s", out401)
	}

	outSecret := formatGeoIPStatus(geoip.Status{
		Configured:        true,
		LastRefreshStatus: "error",
		LastError:         "fetch https://acct:topsecret@download.maxmind.com/db?license_key=MYKEY123&token=TOK456: HTTP 401 Unauthorized\x1b[31m",
	})
	if !strings.Contains(outSecret, "HTTP 401 Unauthorized") {
		t.Fatalf("expected HTTP 401 cause preserved after secret scrubbing:\n%s", outSecret)
	}
	for _, leak := range []string{"topsecret", "MYKEY123", "TOK456", "\x1b"} {
		if strings.Contains(outSecret, leak) {
			t.Fatalf("local CLI leaked %q in Last error:\n%s", leak, outSecret)
		}
	}
	// Trailing ":" delimiter after query value must be preserved rather than swallowed.
	if !strings.Contains(outSecret, "token=REDACTED: HTTP 401 Unauthorized") {
		t.Fatalf("expected ':' delimiter preserved after redacted query param:\n%s", outSecret)
	}

	// URL-prefixed redirect error text must scrub credentials in BOTH URLs.
	redirectErr := "https://first:pw1@a.example.com/db?token=TOK1: redirect to https://acct:topsecret@b.example.com/db?token=TOK456; status 401"
	outRedirect := formatGeoIPStatus(geoip.Status{
		Configured:        true,
		LastRefreshStatus: "error",
		LastError:         redirectErr,
	})
	for _, leak := range []string{"pw1", "TOK1", "topsecret", "TOK456"} {
		if strings.Contains(outRedirect, leak) {
			t.Fatalf("URL-prefixed redirect text leaked %q:\n%s", leak, outRedirect)
		}
	}
	if !strings.Contains(outRedirect, "token=REDACTED: redirect to") || !strings.Contains(outRedirect, "token=REDACTED; status 401") {
		t.Fatalf("expected delimiters preserved in redirect error:\n%s", outRedirect)
	}

	// Quoted URL error preserves closing quote + colon delimiters.
	quotedErr := `Get "https://geo.example.com/db?token=QUOTEDTOK": dial tcp timeout`
	outQuoted := formatGeoIPStatus(geoip.Status{
		Configured:        true,
		LastRefreshStatus: "error",
		LastError:         quotedErr,
	})
	if strings.Contains(outQuoted, "QUOTEDTOK") || !strings.Contains(outQuoted, `token=REDACTED": dial tcp timeout`) {
		t.Fatalf("quoted URL delimiter handling wrong:\n%s", outQuoted)
	}

	// UTF-8 runes that expand under Unicode strings.ToLower (U+0130 'İ') must
	// neither panic nor leak secrets.
	for _, utf8Err := range []string{
		"İtoken=SECRET1",
		"İİtoken=SECRET2&other=1",
		"prefix İİİ https://geo.example.com/db?TOKEN=SECRET3: HTTP 403",
	} {
		red := geoip.FormatLastError(utf8Err)
		for _, leak := range []string{"SECRET1", "SECRET2", "SECRET3"} {
			if strings.Contains(red, leak) {
				t.Fatalf("UTF-8 RedactURL(%q) leaked %q -> %q", utf8Err, leak, red)
			}
		}
	}
}
