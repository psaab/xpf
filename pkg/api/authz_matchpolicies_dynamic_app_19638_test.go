package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #19638: REST match-policies RBAC argument reconstruction must carry
// dynamic_application and application_category so allow-commands/deny-commands
// regexes match them identically to CLI/gRPC.
func TestMatchFormsFromQueryDynamicApp19638(t *testing.T) {
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/security/match-policies?from_zone=trust&to_zone=untrust&dynamic_application=junos:TLS&application_category=web",
		nil,
	)
	forms, ok := matchFormsFromQuery(req, "show security match-policies")
	if !ok || len(forms) == 0 {
		t.Fatalf("matchFormsFromQuery failed: ok=%v forms=%v", ok, forms)
	}
	joined := strings.Join(forms, "\n")
	if !strings.Contains(joined, "dynamic-application junos:TLS") || !strings.Contains(joined, "application-category web") {
		t.Fatalf("matchFormsFromQuery omitted L7 selectors:\n%s", joined)
	}
}
