package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/policymatch"
)

// #19638 (PM01): REST /api/v1/security/match-policies must return indeterminate
// for unclassified tuples hitting L7 dynamic-app/category rules and distinguish
// two classified outcomes for the same 5-tuple.
func TestMatchPoliciesHandlerDynamicApp19638(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy allow-web match source-address any",
		"security policies from-zone trust to-zone untrust policy allow-web match destination-address any",
		"security policies from-zone trust to-zone untrust policy allow-web match application any",
		"security policies from-zone trust to-zone untrust policy allow-web match application-category web",
		"security policies from-zone trust to-zone untrust policy allow-web then permit",
		"security policies from-zone trust to-zone untrust policy deny-mail match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-mail match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-mail match application any",
		"security policies from-zone trust to-zone untrust policy deny-mail match application-category mail",
		"security policies from-zone trust to-zone untrust policy deny-mail then deny",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	query := func(rawQuery string) MatchPoliciesResult {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/security/match-policies?"+rawQuery, nil)
		rec := httptest.NewRecorder()
		srv.matchPoliciesHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q status=%d body=%s", rawQuery, rec.Code, rec.Body.String())
		}
		var env struct {
			Data MatchPoliciesResult `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return env.Data
	}

	base := "from_zone=trust&to_zone=untrust&src_ip=10.0.1.1&dst_ip=198.51.100.1&protocol=tcp&dst_port=443"
	unclass := query(base)
	if unclass.Matched || unclass.DefaultUsed || !unclass.DynamicAppIndeterminate {
		t.Fatalf("unclassified = %+v", unclass)
	}
	if !strings.HasPrefix(unclass.Action, policymatch.DynamicAppNotePrefix) {
		t.Fatalf("unclassified action = %q", unclass.Action)
	}

	web := query(base + "&application_category=web")
	if !web.Matched || web.DynamicAppIndeterminate || web.PolicyName != "allow-web" || web.Action != "permit" {
		t.Fatalf("web = %+v", web)
	}

	mail := query(base + "&application_category=mail")
	if !mail.Matched || mail.DynamicAppIndeterminate || mail.PolicyName != "deny-mail" || mail.Action != "deny" {
		t.Fatalf("mail = %+v", mail)
	}
}
