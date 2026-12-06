package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
)

// #19258: REST coverage proving a [view configure] class without PermAll is
// refused mutations to `system archival`, `security ssh-known-hosts`, and
// their ancestors across set/delete/deactivate/activate/annotate/load/commit,
// while built-in super-user and non-fenced security subtrees stay allowed.

func TestRESTArchivalAndSSHKnownHostsFenced19258(t *testing.T) {
	store := restStore16080(t)
	srv := &Server{store: store}
	cfg := store.ActiveConfig()
	limited := authz.Principal{Class: "limited"}
	su := authz.Principal{Class: "super-user"}

	deniedRoutes := []struct{ route, body string }{
		{"/api/v1/config/set", `{"input":"system archival configuration transfer-on-commit"}`},
		{"/api/v1/config/set", `{"input":"system archival configuration archive-sites scp://drop@h/in"}`},
		{"/api/v1/config/set", `{"input":"security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"}`},
		{"/api/v1/config/delete", `{"input":"system archival"}`},
		{"/api/v1/config/delete", `{"input":"security ssh-known-hosts"}`},
		{"/api/v1/config/delete", `{"input":"security"}`},
		{"/api/v1/config/deactivate", `{"input":"security"}`},
		{"/api/v1/config/activate", `{"input":"system archival"}`},
		{"/api/v1/config/annotate", `{"path":"security ssh-known-hosts","comment":"pinned"}`},
	}
	for _, tc := range deniedRoutes {
		r := httptest.NewRequest(http.MethodPost, tc.route, strings.NewReader(tc.body))
		if err := srv.authorizeRESTConfigMutation(r, cfg, limited); err == nil {
			t.Errorf("REST %s %s ALLOWED for [view configure] (#19258)", tc.route, tc.body)
		}
		rSU := httptest.NewRequest(http.MethodPost, tc.route, strings.NewReader(tc.body))
		if err := srv.authorizeRESTConfigMutation(rSU, cfg, su); err != nil {
			t.Errorf("REST super-user refused %s %s: %v", tc.route, tc.body, err)
		}
	}

	// Non-fenced sibling stays allowed for limited.
	rOK := httptest.NewRequest(http.MethodPost, "/api/v1/config/set",
		strings.NewReader(`{"input":"security zones security-zone trust description ok"}`))
	if err := srv.authorizeRESTConfigMutation(rOK, cfg, limited); err != nil {
		t.Fatalf("REST non-fenced security zones refused: %v", err)
	}

	// Load merge / set / override / rescue and rollback 1 are denied for
	// limited and allowed for super-user.
	for _, tc := range []struct{ route, body string }{
		{"/api/v1/config/load", `{"mode":"merge","content":"set system archival configuration transfer-on-commit"}`},
		{"/api/v1/config/load", `{"mode":"set","content":"set security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"}`},
		{"/api/v1/config/load", `{"mode":"merge","content":"groups { G { security { ssh-known-hosts { host h { ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest; } } } } } apply-groups G;"}`},
		{"/api/v1/config/load", `{"mode":"override","content":"set system host-name ok"}`},
		{"/api/v1/config/load", `{"mode":"rescue","content":""}`},
		{"/api/v1/config/rollback", `{"n":1}`},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.route, strings.NewReader(tc.body))
		if err := srv.authorizeRESTConfigLoad(r, cfg, limited); err == nil {
			t.Errorf("REST %s %s ALLOWED for [view configure] (#19258)", tc.route, tc.body)
		}
		rSU := httptest.NewRequest(http.MethodPost, tc.route, strings.NewReader(tc.body))
		if err := srv.authorizeRESTConfigLoad(rSU, cfg, su); err != nil {
			t.Errorf("REST super-user refused %s %s: %v", tc.route, tc.body, err)
		}
	}

	// Commit gate denies group-expanded archival/known-hosts for limited, allows for super-user.
	if err := store.SetFromInput("groups G security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"); err != nil {
		t.Fatalf("stage group: %v", err)
	}
	if err := store.SetFromInput("apply-groups G"); err != nil {
		t.Fatalf("stage apply-groups: %v", err)
	}
	rCommit := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if err := srv.authorizeRESTConfigCommit14981(rCommit, cfg, limited); err == nil {
		t.Error("REST commit of group-expanded ssh-known-hosts ALLOWED for [view configure] (#19258)")
	}
	rCommitSU := httptest.NewRequest(http.MethodPost, "/api/v1/config/commit", strings.NewReader("{}"))
	if err := srv.authorizeRESTConfigCommit14981(rCommitSU, cfg, su); err != nil {
		t.Errorf("REST super-user commit refused: %v", err)
	}
}
