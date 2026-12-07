package api

import (
	"net/http/httptest"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
)

// #19421: live REST gate parity for keyword children of optional dynamic
// nodes. GET /api/v1/interfaces/detail is charged `show interfaces detail`,
// which previously collapsed via ChargeForms -> CanonicalForms to also judge
// bare `show interfaces`, widening `allow-commands "^show interfaces$"` and
// triggering the compound allow+deny rescue bypass.
func TestRESTOptionalDynamicKeywordPeek19421(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name, deny, allow, url string
		wantDeny               bool
	}{
		{"allow bare interfaces rejects interfaces detail", "", `^show interfaces$`, "/api/v1/interfaces/detail", true},
		{"compound allow version plus deny interfaces rejects detail", `^show interfaces$`, `^show version$`, "/api/v1/interfaces/detail", true},
		{"allow interfaces detail admits interfaces detail", "", `^show interfaces detail$`, "/api/v1/interfaces/detail", false},
		{"allow bare interfaces admits bare interfaces control", "", `^show interfaces$`, "/api/v1/interfaces", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := restCfg16472(t, tc.deny, tc.allow)
			r := httptest.NewRequest("GET", tc.url, nil)
			err := s.authorizeRESTCommand(r, cfg, authz.Principal{Class: "ops"})
			if denied := err != nil; denied != tc.wantDeny {
				t.Errorf("REST %s under deny=%q allow=%q: denied=%v, want %v (err=%v)",
					tc.url, tc.deny, tc.allow, denied, tc.wantDeny, err)
			}
		})
	}
}
