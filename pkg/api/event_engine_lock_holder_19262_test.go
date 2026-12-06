package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19262: an unmapped format-valid REST session header (rest-<32hex>) must be
// refused with 409 Conflict across Set/Delete/Load/Rollback/CommitCheck/Commit
// while the event engine holds its reserved exclusive system config lock, and
// a spoofed system:event-engine:* header must be rejected with 400 Bad Request.
func TestRESTClientRefusedDuringEventEngineSystemLock19262(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	holder, err := store.EnterConfigureSystem(configstore.EventEnginePrincipal)
	if err != nil {
		t.Fatalf("EnterConfigureSystem: %v", err)
	}
	defer store.ExitConfigureSession(holder)

	if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name event-remediated"); err != nil {
		t.Fatalf("stage event remediation: %v", err)
	}
	before := store.ShowCandidateSet()

	var commitCalled bool
	s := &Server{
		store: store,
		commitFn: func(context.Context, configstore.CommitAuthority, string) (*config.Config, error) {
			commitCalled = true
			return nil, nil
		},
	}

	const unboundRESTSession = "rest-0123456789abcdef0123456789abcdef"

	cases := []struct {
		name    string
		path    string
		body    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"Set", "/api/v1/config/set", `{"input":"system host-name hijacked"}`, s.configSetHandler},
		{"Delete", "/api/v1/config/delete", `{"input":"system host-name"}`, s.configDeleteHandler},
		{"LoadMerge", "/api/v1/config/load", `{"mode":"merge","content":"set system host-name hijacked"}`, s.configLoadHandler},
		{"LoadOverride", "/api/v1/config/load", `{"mode":"override","content":"system { host-name hijacked; }"}`, s.configLoadHandler},
		{"Rollback0", "/api/v1/config/rollback", `{"n":0}`, s.configRollbackHandler},
		{"CommitCheck", "/api/v1/config/commit-check", "", s.configCommitCheckHandler},
		{"Commit", "/api/v1/config/commit", "", s.configCommitHandler},
		{"Enter", "/api/v1/config/enter", "", s.configEnterHandler},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			withRESTConfigSession(req, unboundRESTSession)
			tc.handler(rr, req)
			if rr.Code != http.StatusConflict {
				t.Errorf("REST %s during event-engine lock = %d, want 409; body: %s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
	if commitCalled {
		t.Fatal("REST commit invoked commitFn while event engine held system lock")
	}

	// Spoofing the actual system holder token in X-Config-Session is rejected as malformed (400).
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/config/set", strings.NewReader(`{"input":"system host-name spoofed"}`))
	withRESTConfigSession(req, holder)
	s.configSetHandler(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("REST set with spoofed system holder = %d, want 400; body: %s", rr.Code, rr.Body.String())
	}

	// Exit from non-holder REST session must not release the system lock.
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/config/exit", nil)
	withRESTConfigSession(req, unboundRESTSession)
	s.configExitHandler(rr, req)
	if got, locked := store.ConfigHolder(); !locked || got != holder {
		t.Fatalf("ConfigHolder() after non-holder REST exit = (%q, %v), want (%q, true)", got, locked, holder)
	}
	if after := store.ShowCandidateSet(); after != before {
		t.Fatalf("REST client mutated event-engine candidate:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
