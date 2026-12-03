package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19071: REST config-lock refusals must return 409 Conflict (never 403
// Forbidden), while authorization denials return 403 Forbidden (never 409
// Conflict), and the lock holder succeeds with 200 OK.
func TestRESTConfigLockVsAuthzStatus_19071(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, authzTestConfig)

	var mu sync.Mutex
	peerUID := uint32(authzUIDSuperuser)
	resolver := func(net.Addr, net.Addr) authz.PeerIdentity {
		mu.Lock()
		defer mu.Unlock()
		return authz.PeerIdentity{UID: peerUID, OK: true, Local: true}
	}
	setUID := func(uid uint32) {
		mu.Lock()
		peerUID = uid
		mu.Unlock()
	}

	_, baseURL := authzServer(t, Config{
		Store:        store,
		PeerLookupFn: resolver,
		CommitFn: func(_ context.Context, a configstore.CommitAuthority, comment string) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitWithDescriptionGenAs(a, comment, gen)
		},
		CommitConfirmedFn: func(_ context.Context, a configstore.CommitAuthority, minutes int) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitConfirmedGenAs(a, minutes, gen)
		},
	})

	doPost := func(uid uint32, path, sessionID, body string) (int, string) {
		t.Helper()
		setUID(uid)
		// Fresh transport per request so ConnContext resolves the current uid.
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest("POST", baseURL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest(%s): %v", path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if sessionID != "" {
			req.Header.Set(restConfigSessionHeader, sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	// Mint a legitimately principal-bound REST session token for the authorized
	// non-holder, then force-exit so another holder can take the lock while
	// this token remains bound to the authorized principal.
	code, body := doPost(authzUIDSuperuser, "/api/v1/config/enter", "", "")
	if code != http.StatusOK {
		t.Fatalf("otherAuthed initial enter: status=%d body=%s", code, body)
	}
	var enterResp struct {
		Data struct {
			SessionID string `json:"session_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &enterResp); err != nil || enterResp.Data.SessionID == "" {
		t.Fatalf("parse session_id from %s: %v", body, err)
	}
	otherToken := enterResp.Data.SessionID
	store.ForceExitConfigure()

	// Holder enters and stages a change.
	code, body = doPost(authzUIDSuperuser, "/api/v1/config/enter", "", "")
	if code != http.StatusOK {
		t.Fatalf("holder enter: status=%d body=%s", code, body)
	}
	enterResp.Data.SessionID = ""
	if err := json.Unmarshal([]byte(body), &enterResp); err != nil || enterResp.Data.SessionID == "" {
		t.Fatalf("parse holder session_id from %s: %v", body, err)
	}
	holderToken := enterResp.Data.SessionID

	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/set", holderToken, `{"input":"system host-name rest-held-19071"}`); code != http.StatusOK {
		t.Fatalf("holder set: status=%d body=%s", code, body)
	}

	// Authorized non-holder gets 409 Conflict (NOT 403 Forbidden) on enter,
	// set, delete, commit-check, commit, commit-confirmed.
	for _, tc := range []struct {
		name string
		path string
		tok  string
		body string
	}{
		{"enter", "/api/v1/config/enter", "", ""},
		{"set", "/api/v1/config/set", otherToken, `{"input":"system host-name intruder-19071"}`},
		{"delete", "/api/v1/config/delete", otherToken, `{"input":"system host-name"}`},
		{"rollback", "/api/v1/config/rollback", otherToken, `{"n":0}`},
		{"commit-check", "/api/v1/config/commit-check", otherToken, ""},
		{"commit", "/api/v1/config/commit", otherToken, ""},
		{"commit-confirmed", "/api/v1/config/commit-confirmed", otherToken, `{"minutes":5}`},
	} {
		code, body = doPost(authzUIDSuperuser, tc.path, tc.tok, tc.body)
		if code != http.StatusConflict {
			t.Errorf("authorized non-holder %s: status=%d, want 409 Conflict (not 403 Forbidden); body=%s", tc.name, code, body)
		}
	}

	// Unauthorized caller (read-only) gets 403 Forbidden (NOT 409 Conflict).
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"enter", "/api/v1/config/enter", ""},
		{"set", "/api/v1/config/set", `{"input":"system host-name nope"}`},
		{"commit", "/api/v1/config/commit", ""},
	} {
		code, body = doPost(authzUIDReadOnly, tc.path, "", tc.body)
		if code != http.StatusForbidden {
			t.Errorf("unauthorized read-only %s: status=%d, want 403 Forbidden (not 409 Conflict); body=%s", tc.name, code, body)
		}
	}

	// Holder commits and succeeds with 200 OK.
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/commit", holderToken, ""); code != http.StatusOK {
		t.Fatalf("holder commit: status=%d, want 200 OK; body=%s", code, body)
	}
	if got := store.ActiveConfig().System.HostName; got != "rest-held-19071" {
		t.Fatalf("active host-name = %q, want rest-held-19071", got)
	}
}
