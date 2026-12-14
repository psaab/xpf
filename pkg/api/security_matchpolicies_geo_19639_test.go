package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/policymatch"
)

// #19639 (PM02): REST /api/v1/security/match-policies must never emit a
// definite terminal verdict for a GeoIP/ASN-constrained policy when no GeoIP
// database snapshot is available, and must evaluate positive/negative GeoIP
// matches with generation identity when GeoIPViewFn is wired.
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
		"security policies from-zone trust to-zone untrust policy permit-us match source-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match destination-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match application any",
		"security policies from-zone trust to-zone untrust policy permit-us match source-country US",
		"security policies from-zone trust to-zone untrust policy permit-us then permit",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	call := func(srv *Server, srcIP string) MatchPoliciesResult {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/security/match-policies?from_zone=trust&to_zone=untrust&src_ip="+srcIP+"&dst_ip=192.0.2.1&protocol=tcp", nil)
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
		return env.Data
	}

	// 1. Unwired GeoIP -> geoip_unresolved, never definite verdict.
	unres := call(&Server{store: store}, "198.51.100.1")
	if unres.Matched || unres.DefaultUsed || !unres.GeoIPUnresolved {
		t.Fatalf("expected geoip_unresolved without definite verdict, got %+v", unres)
	}
	if !strings.HasPrefix(unres.Action, policymatch.GeoIPUnresolvedNotePrefix) {
		t.Fatalf("action = %q, want prefix %q", unres.Action, policymatch.GeoIPUnresolvedNotePrefix)
	}

	// 2. Wired atomic GeoIPViewFn -> RU matches deny-ru, US matches permit-us, both report gen=29.
	ccUS, _ := geoip.ParseCountry("US")
	ccRU, _ := geoip.ParseCountry("RU")
	srvGeo := &Server{
		store: store,
		geoIPViewFn: func() geoip.LookupView {
			return geoip.NewTestLookupView(29, true, false, func(ip netip.Addr) geoip.LookupResult {
				switch ip.String() {
				case "198.51.100.1":
					return geoip.LookupResult{IP: ip, Country: ccUS, FoundCountry: true}
				case "203.0.113.1":
					return geoip.LookupResult{IP: ip, Country: ccRU, FoundCountry: true}
				default:
					return geoip.LookupResult{IP: ip}
				}
			})
		},
	}
	ru := call(srvGeo, "203.0.113.1")
	if !ru.Matched || ru.PolicyName != "deny-ru" || ru.Action != "deny" || ru.GeoIPGeneration != 29 {
		t.Fatalf("RU = %+v, want deny-ru gen=29", ru)
	}
	us := call(srvGeo, "198.51.100.1")
	if !us.Matched || us.PolicyName != "permit-us" || us.Action != "permit" || us.GeoIPGeneration != 29 {
		t.Fatalf("US = %+v, want permit-us gen=29", us)
	}
}
