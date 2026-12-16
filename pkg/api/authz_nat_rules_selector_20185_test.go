package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestNATRulesSelectorCannotBypassSourceDeny_20185 verifies that
// GET /api/v1/security/nat/rules cannot bypass a source NAT deny-commands or
// destination-only allow-commands rule via ?type=destination or
// ?nat_type=destination, including rule-set-scoped source denials, and that
// natRuleStatsHandler rejects unsupported type selectors with 400 (#20185).
func TestNATRulesSelectorCannotBypassSourceDeny_20185(t *testing.T) {
	// 1. Bare source-NAT deny must refuse every selector spelling.
	srcDeny := cfg14146(t, "^show security nat source rule$", "")
	for _, path := range []string{
		"/api/v1/security/nat/rules",
		"/api/v1/security/nat/rules?type=source",
		"/api/v1/security/nat/rules?type=destination",
		"/api/v1/security/nat/rules?nat_type=destination",
	} {
		if err := call9952(t, srcDeny, "limited", "GET", path, ""); err == nil {
			t.Errorf("GET %s ALLOWED under source-NAT deny (#20185)", path)
		}
	}

	// 2. Rule-set-scoped source-NAT deny must fire even with ?type=destination.
	rsDeny := cfg14146(t, "^show security nat source rule-set rs1$", "")
	if err := call9952(t, rsDeny, "limited", "GET", "/api/v1/security/nat/rules?type=destination&rule_set=rs1", ""); err == nil {
		t.Error("GET /api/v1/security/nat/rules?type=destination&rule_set=rs1 ALLOWED under source rule-set deny (#20185)")
	}
	if err := call9952(t, rsDeny, "limited", "GET", "/api/v1/security/nat/rules?rule_set=rs2", ""); err != nil {
		t.Errorf("permitted sibling rule-set rs2 refused: %v", err)
	}

	// 3. Destination-only allow-commands must not admit the source-only route.
	dstOnly := cfg14146(t, "", "^show security nat destination rule$")
	for _, path := range []string{
		"/api/v1/security/nat/rules?type=destination",
		"/api/v1/security/nat/rules?nat_type=destination",
	} {
		if err := call9952(t, dstOnly, "limited", "GET", path, ""); err == nil {
			t.Errorf("GET %s ALLOWED under destination-only allow (#20185)", path)
		}
	}

	// 4. Handler rejects non-source ?type= / ?nat_type= selectors with 400 and
	// still serves bare and ?type=source with 200.
	store := authzStore(t, `
security {
    zones {
        security-zone trust;
        security-zone untrust;
    }
    nat {
        source {
            rule-set rs1 {
                from zone trust;
                to zone untrust;
                rule r1 {
                    match {
                        source-address 10.0.0.0/24;
                    }
                    then {
                        source-nat {
                            interface;
                        }
                    }
                }
            }
        }
    }
}
`)
	srv := &Server{store: store}
	for _, bad := range []string{
		"/api/v1/security/nat/rules?type=destination",
		"/api/v1/security/nat/rules?nat_type=destination",
		"/api/v1/security/nat/rules?type=bogus",
	} {
		rec := httptest.NewRecorder()
		srv.natRuleStatsHandler(rec, httptest.NewRequest(http.MethodGet, bad, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400 (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}
	for _, good := range []string{
		"/api/v1/security/nat/rules",
		"/api/v1/security/nat/rules?type=source",
		"/api/v1/security/nat/rules?nat_type=source",
	} {
		rec := httptest.NewRecorder()
		srv.natRuleStatsHandler(rec, httptest.NewRequest(http.MethodGet, good, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200 (body=%s)", good, rec.Code, rec.Body.String())
		}
	}
}
