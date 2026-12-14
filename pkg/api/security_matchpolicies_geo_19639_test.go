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

// #19639 (PM02): REST /api/v1/security/match-policies must never emit a
// definite terminal verdict for a GeoIP/ASN-constrained policy when no GeoIP
// database snapshot is available.
func TestMatchPoliciesHandlerGeoIPUnresolved19639(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy deny-ru match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match application any",
		"security policies from-zone trust to-zone untrust policy deny-ru match source-country RU",
		"security policies from-zone trust to-zone untrust policy deny-ru then deny",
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
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/match-policies?from_zone=trust&to_zone=untrust&src_ip=198.51.100.1&dst_ip=203.0.113.1&protocol=tcp", nil)
	rec := httptest.NewRecorder()
	srv.matchPoliciesHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data MatchPoliciesResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if env.Data.Matched || env.Data.DefaultUsed || !env.Data.GeoIPUnresolved {
		t.Fatalf("expected geoip_unresolved without definite verdict, got %+v", env.Data)
	}
	if !strings.HasPrefix(env.Data.Action, policymatch.GeoIPUnresolvedNotePrefix) {
		t.Fatalf("action = %q, want prefix %q", env.Data.Action, policymatch.GeoIPUnresolvedNotePrefix)
	}
}
