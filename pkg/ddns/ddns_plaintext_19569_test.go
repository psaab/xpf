package ddns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// ddns_plaintext_19569_test.go: #19569 fail-on-revert proofs (runtime side).
//
// renderGenericURL expands ONLY %h, %i, %u, %p, and %%, and sends braces
// and enclosed bytes verbatim. A brace-wrapped literal value such as
// {{SECRET}} over non-loopback http:// must therefore be refused by both
// the construction belt (newGenericBackend) and the issuance belt
// (UpsertLease), while https://, loopback http://, and genuine
// specifier-only http:// controls continue to work.
//
// RED-on-revert: restoring the {{...}} skip in
// config.ddnsTemplateValueHasLiteral makes every probe below construct
// clean and lets UpsertLease bypass the issuance belt.

func TestDDNS19569GenericRefusesBraceWrappedLiteralPlaintext(t *testing.T) {
	queryProbes := []struct {
		tmpl   string
		secret string
	}{
		{"http://host.example/upd?token={{SECRET}}", "SECRET"},
		{"http://host.example/upd?x={{token}}", "token"},
		{"http://host.example/upd?x=%h{{SECRET}}%i", "SECRET"},
		{"http://host.example/upd?pass={{LITERALPW}}&ip=%i", "LITERALPW"},
		{"http://host.example/upd?x={{}}", "{{}}"},
		{"http://host.example/upd?x={{%h}}", "{{%h}}"},
	}
	for _, tc := range queryProbes {
		p := &config.DDNSProvider{Name: "g", Backend: "generic", URLTemplate: tc.tmpl}
		if _, err := newGenericBackend(p, nil); err == nil {
			t.Fatalf("generic http template %q must be refused at construction", tc.tmpl)
		} else if strings.Contains(err.Error(), tc.secret) {
			t.Fatalf("construction error leaks query token %q for %q: %v", tc.secret, tc.tmpl, err)
		}
		if !config.DDNSCredentialBearing(p) {
			t.Fatalf("DDNSCredentialBearing(%q) = false, want true", tc.tmpl)
		}
		if !config.DDNSTemplateCarriesLiteralToken(tc.tmpl) {
			t.Fatalf("DDNSTemplateCarriesLiteralToken(%q) = false, want true", tc.tmpl)
		}
	}

	pathProbe := "http://host.example/update/token={{SECRET}}"
	if _, err := newGenericBackend(&config.DDNSProvider{Name: "g", Backend: "generic", URLTemplate: pathProbe}, nil); err == nil {
		t.Fatalf("generic http template %q must be refused at construction", pathProbe)
	}
	if !config.DDNSTemplateCarriesLiteralToken(pathProbe) {
		t.Fatalf("DDNSTemplateCarriesLiteralToken(%q) = false, want true", pathProbe)
	}
}

type roundTripFunc19569 func(*http.Request) (*http.Response, error)

func (f roundTripFunc19569) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// Issuance belt: even if a genericBackend struct is built directly,
// UpsertLease must refuse a brace-wrapped http:// template before issuing
// any network request.
func TestDDNS19569GenericUpsertBeltRefusesBraceWrapped(t *testing.T) {
	for _, tmpl := range []string{
		"http://host.example/upd?token={{SECRET}}&ip=%i",
		"http://host.example/upd?x=%h{{SECRET}}%i",
		"http://host.example/update/token={{SECRET}}",
	} {
		var sentURL string
		b := &genericBackend{
			name:        "g",
			urlTemplate: tmpl,
			okTokens:    defaultGenericOKTokens,
			client: &http.Client{
				Transport: roundTripFunc19569(func(r *http.Request) (*http.Response, error) {
					sentURL = r.URL.String()
					return nil, context.Canceled
				}),
			},
		}
		err := b.UpsertLease(context.Background(), hostRecord(t, "wan.example.net", "203.0.113.5"))
		if sentURL != "" {
			t.Fatalf("UpsertLease transmitted brace-wrapped http template %q in cleartext as %q", tmpl, sentURL)
		}
		if err == nil {
			t.Fatalf("UpsertLease must refuse brace-wrapped http template %q before issuing a request", tmpl)
		}
	}
}

// Direct renderer & loopback proof: renderGenericURL expands only
// %h/%i/%u/%p/%% and transmits {{SECRET}} verbatim on the wire. Over
// loopback http (test harness exemption) the verbatim token arrives at the
// server, confirming why non-loopback http:// must never exempt {{...}}.
func TestDDNS19569RenderGenericURLSendsBracesVerbatim(t *testing.T) {
	got := renderGenericURL(
		"https://host.example/upd?host=%h&ip=%i&token={{SECRET}}&pct=%%",
		"wan.example.net", "203.0.113.5", "alice", "pw",
	)
	want := "https://host.example/upd?host=wan.example.net&ip=203.0.113.5&token={{SECRET}}&pct=%"
	if got != want {
		t.Fatalf("renderGenericURL = %q, want %q", got, want)
	}

	var hits int32
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte("good 203.0.113.5\n"))
	}))
	defer srv.Close()

	b, err := newGenericBackend(&config.DDNSProvider{
		Name: "g", Backend: "generic", URLTemplate: srv.URL + "/upd?token={{SECRET}}&ip=%i",
	}, nil)
	if err != nil {
		t.Fatalf("loopback generic http must construct: %v", err)
	}
	if err := b.UpsertLease(context.Background(), hostRecord(t, "wan.example.net", "203.0.113.5")); err != nil {
		t.Fatalf("UpsertLease: %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("hits=%d want 1", n)
	}
	if !strings.Contains(gotQuery, "token={{SECRET}}") {
		t.Fatalf("rendered query %q must carry {{SECRET}} verbatim on loopback", gotQuery)
	}
}

// Controls: https:// brace-wrapped templates and documented specifier-only
// http:// templates still construct cleanly.
func TestDDNS19569ControlsConstruct(t *testing.T) {
	controls := []string{
		"https://host.example/upd?token={{SECRET}}",
		"https://host.example/upd?x=%h{{SECRET}}%i",
		"http://host.example/upd?host=%h&ip=%i",
		"http://host.example/upd?lit=%%",
		"http://host.example/upd?x=%h%i%%",
		"http://host.example/upd?flag=&ip=%i",
		"http://host.example/upd?flag&ip=%i",
		"http://host.example/update/SECRET",
		"http://host.example/update/token=%h",
	}
	for _, tmpl := range controls {
		p := &config.DDNSProvider{Name: "g", Backend: "generic", URLTemplate: tmpl}
		if _, err := newGenericBackend(p, nil); err != nil {
			t.Fatalf("control %q must construct: %v", tmpl, err)
		}
	}
}
