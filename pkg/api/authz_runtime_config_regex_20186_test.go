package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
)

func cfgWithConfigRegex20186(t *testing.T, denyCfg, allowCfg string) *config.Config {
	t.Helper()
	text := "system {\n    login {\n        class scoped {\n            permissions [ configure view ];\n"
	if denyCfg != "" {
		text += "            deny-configuration \"" + denyCfg + "\";\n"
	}
	if allowCfg != "" {
		text += "            allow-configuration \"" + allowCfg + "\";\n"
	}
	text += "        }\n        class open-cfg {\n            permissions [ configure view ];\n        }\n    }\n}\n"
	return authzStore(t, text).ActiveConfig()
}

// TestRuntimePermConfigMutationsEnforceConfigRegexes_20186 verifies that
// deny-configuration and allow-configuration are enforced on ephemeral RIB,
// forwarding-group member admin, and CNI attach/detach REST mutations, and
// that every PermConfig route in restMutationPermissions is covered by a
// configuration gate or explicit ungated declaration (#20186).
func TestRuntimePermConfigMutationsEnforceConfigRegexes_20186(t *testing.T) {
	srv := &Server{}
	scoped := authz.Principal{Source: authz.SourcePeerUID, Username: "scoped", Class: "scoped"}
	openCfg := authz.Principal{Source: authz.SourcePeerUID, Username: "open", Class: "open-cfg"}

	type testCase struct {
		name      string
		method    string
		path      string
		body      string
		denyRe    string
		allowRe   string
		otherRe   string
		allowOnly string
	}

	cases := []testCase{
		{
			name:      "ephemeral_source_put",
			method:    http.MethodPut,
			path:      "/api/v1/routing/ephemeral/sources/agent1",
			body:      `{"ttl_seconds":30}`,
			denyRe:    "routing-options",
			allowRe:   "^routing-options ephemeral source agent1$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "ephemeral_source_delete",
			method:    http.MethodDelete,
			path:      "/api/v1/routing/ephemeral/sources/agent1",
			denyRe:    "routing-options",
			allowRe:   "^routing-options ephemeral source agent1$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "ephemeral_routes_upsert",
			method:    http.MethodPost,
			path:      "/api/v1/routing/ephemeral/sources/agent1/routes",
			body:      `{"routes":[]}`,
			denyRe:    "routing-options ephemeral",
			allowRe:   "^routing-options ephemeral source agent1 route$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "ephemeral_routes_sync",
			method:    http.MethodPost,
			path:      "/api/v1/routing/ephemeral/sources/agent1/routes:sync",
			body:      `{"routes":[]}`,
			denyRe:    "routing-options ephemeral",
			allowRe:   "^routing-options ephemeral source agent1 route$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "ephemeral_routes_delete",
			method:    http.MethodDelete,
			path:      "/api/v1/routing/ephemeral/sources/agent1/routes?prefix=198.51.100.1/32",
			denyRe:    "routing-options",
			allowRe:   "^routing-options ephemeral source agent1 route$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "forwarding_member_admin_put",
			method:    http.MethodPut,
			path:      "/api/v1/forwarding/groups/wan/members/isp-a/admin",
			body:      `{"admin":"drain"}`,
			denyRe:    "forwarding-options",
			allowRe:   "^forwarding-options forwarding-group wan member isp-a$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "forwarding_member_admin_delete",
			method:    http.MethodDelete,
			path:      "/api/v1/forwarding/groups/wan/members/isp-a/admin",
			denyRe:    "forwarding-options forwarding-group wan",
			allowRe:   "^forwarding-options forwarding-group wan member isp-a$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "cni_attach",
			method:    http.MethodPost,
			path:      "/api/v1/cni/attach",
			body:      `{"host_if":"xpf0abc","mode":"afxdp","pod_ip":"10.244.0.2/32","gateway":"10.244.0.1"}`,
			denyRe:    "^interfaces",
			allowRe:   "^interfaces cni xpf0abc$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
		{
			name:      "cni_detach",
			method:    http.MethodPost,
			path:      "/api/v1/cni/detach",
			body:      `{"host_if":"xpf0abc"}`,
			denyRe:    "interfaces cni",
			allowRe:   "^interfaces cni xpf0abc$",
			otherRe:   "^security",
			allowOnly: "^security",
		},
	}

	makeReq := func(method, path, body string) *http.Request {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		return r
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Denied subtree must return error.
			denyCfg := cfgWithConfigRegex20186(t, tc.denyRe, "")
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), denyCfg, scoped); err == nil {
				t.Fatalf("%s %s ALLOWED under deny-configuration %q (#20186)", tc.method, tc.path, tc.denyRe)
			}

			// Allowlist covering only a different subtree must return error.
			wrongAllow := cfgWithConfigRegex20186(t, "", tc.allowOnly)
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), wrongAllow, scoped); err == nil {
				t.Fatalf("%s %s ALLOWED under allow-configuration %q (#20186)", tc.method, tc.path, tc.allowOnly)
			}

			// Allowlist matching the subtree must succeed.
			goodAllow := cfgWithConfigRegex20186(t, "", tc.allowRe)
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), goodAllow, scoped); err != nil {
				t.Fatalf("%s %s DENIED under matching allow-configuration %q: %v", tc.method, tc.path, tc.allowRe, err)
			}

			// Unrelated deny must succeed.
			otherDeny := cfgWithConfigRegex20186(t, tc.otherRe, "")
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), otherDeny, scoped); err != nil {
				t.Fatalf("%s %s DENIED under unrelated deny-configuration %q: %v", tc.method, tc.path, tc.otherRe, err)
			}

			// Unrestricted PermConfig class (no *-configuration regex) must succeed.
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), denyCfg, openCfg); err != nil {
				t.Fatalf("%s %s DENIED for non-regex PermConfig class: %v", tc.method, tc.path, err)
			}
		})
	}

	// Non-regex PermConfig class (open-cfg) must bypass body decoding and
	// synthetic-token validation so handlers retain 400s for malformed JSON and
	// accept identifiers like pod+0/cni@0, while regex-restricted classes fail
	// closed (#20186).
	nonRegexBypassCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"cni_attach_malformed_json", http.MethodPost, "/api/v1/cni/attach", "{bad"},
		{"cni_detach_malformed_json", http.MethodPost, "/api/v1/cni/detach", "{bad"},
		{"cni_attach_unsafe_token", http.MethodPost, "/api/v1/cni/attach", `{"host_if":"pod+0"}`},
		{"cni_detach_unsafe_token", http.MethodPost, "/api/v1/cni/detach", `{"host_if":"cni@0"}`},
		{"ephemeral_unsafe_source", http.MethodPut, "/api/v1/routing/ephemeral/sources/pod+0", `{"ttl_seconds":30}`},
		{"forwarding_unsafe_member", http.MethodPut, "/api/v1/forwarding/groups/wan/members/cni@0/admin", `{"admin":"drain"}`},
	}
	denyUnrelated := cfgWithConfigRegex20186(t, "^security", "")
	for _, tc := range nonRegexBypassCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), denyUnrelated, openCfg); err != nil {
				t.Fatalf("%s: non-regex PermConfig class unexpectedly denied: %v", tc.name, err)
			}
			if err := srv.authorizeRESTConfigMutation(makeReq(tc.method, tc.path, tc.body), denyUnrelated, scoped); err == nil {
				t.Fatalf("%s: regex-restricted class unexpectedly allowed malformed/unsafe runtime mutation", tc.name)
			}
		})
	}

	// Empty host_if on CNI attach/detach must still charge `interfaces cni` and
	// deny under `deny-configuration "interfaces cni"` or unrelated allowlists.
	denyCNI := cfgWithConfigRegex20186(t, "interfaces cni", "")
	allowCNIBare := cfgWithConfigRegex20186(t, "", "^interfaces cni$")
	for _, path := range []string{"/api/v1/cni/attach", "/api/v1/cni/detach"} {
		for _, body := range []string{`{}`, `{"host_if":""}`} {
			if err := srv.authorizeRESTConfigMutation(makeReq(http.MethodPost, path, body), denyCNI, scoped); err == nil {
				t.Fatalf("POST %s body=%s ALLOWED under deny-configuration \"interfaces cni\"", path, body)
			}
			if err := srv.authorizeRESTConfigMutation(makeReq(http.MethodPost, path, body), allowCNIBare, scoped); err != nil {
				t.Fatalf("POST %s body=%s DENIED under allow-configuration \"^interfaces cni$\": %v", path, body, err)
			}
		}
	}
}

// TestEveryPermConfigMutationRouteIsConfigRegexAccountedFor_20186 pins that
// every PermConfig route in restMutationPermissions is accounted for by one of
// restConfigMutationRoutes, restConfigContentRoutes, restConfigRoutesUngated,
// or isRuntimeConfigMutationRoute20186 (#20186).
func TestEveryPermConfigMutationRouteIsConfigRegexAccountedFor_20186(t *testing.T) {
	for route, perm := range restMutationPermissions {
		if perm != config.PermConfig {
			continue
		}
		_, pathGated := restConfigMutationRoutes[route]
		_, contentGated := restConfigContentRoutes[route]
		_, declaredUngated := restConfigRoutesUngated[route]
		runtimeGated := isRuntimeConfigMutationRoute20186(route)
		if !pathGated && !contentGated && !declaredUngated && !runtimeGated {
			t.Errorf("PermConfig mutation route %q has no *-configuration regex adjudication or ungated declaration (#20186)", route)
		}
	}
}
