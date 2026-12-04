package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19071: writeConfigMutationError maps lock-holder refusals to 409 Conflict
// (never 403 Forbidden), busy commit-check to 429 Too Many Requests, and other
// mutation errors to 400 Bad Request. Shared by both configConfirmHandler and
// configCommitHandler's ConfirmOnly branch.
func TestWriteConfigMutationError_19071(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"ErrConfigLockedByOther", configstore.ErrConfigLockedByOther, http.StatusConflict},
		{"wrapped ErrConfigLockedByOther", fmt.Errorf("confirm: %w", configstore.ErrConfigLockedByOther), http.StatusConflict},
		{"ErrConfigLocked", configstore.ErrConfigLocked, http.StatusConflict},
		{"ErrCommitCheckBusy", configstore.ErrCommitCheckBusy, http.StatusTooManyRequests},
		{"other mutation error", errors.New("syntax error"), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			writeConfigMutationError(rr, tc.err)
			if rr.Code != tc.want {
				t.Fatalf("writeConfigMutationError(%v) = %d, want %d; body=%s", tc.err, rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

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

	// Authorized non-holder gets 409 Conflict (NOT 403 Forbidden) across all
	// config mutation endpoints.
	for _, tc := range []struct {
		name string
		path string
		tok  string
		body string
	}{
		{"enter", "/api/v1/config/enter", "", ""},
		{"set", "/api/v1/config/set", otherToken, `{"input":"system host-name intruder-19071"}`},
		{"delete", "/api/v1/config/delete", otherToken, `{"input":"system host-name"}`},
		{"deactivate", "/api/v1/config/deactivate", otherToken, `{"input":"system host-name"}`},
		{"activate", "/api/v1/config/activate", otherToken, `{"input":"system host-name"}`},
		{"load", "/api/v1/config/load", otherToken, `{"mode":"set","content":"set system host-name intruder-19071"}`},
		{"annotate", "/api/v1/config/annotate", otherToken, `{"path":"system","comment":"intruder"}`},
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
		{"confirm", "/api/v1/config/confirm", ""},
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

	// Arm a commit-confirmed window as holder and verify /confirm + bare /commit
	// (ConfirmOnly): non-holder gets 409, read-only gets 403, holder gets 200.
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/set", holderToken, `{"input":"system host-name rest-confirmed-19071"}`); code != http.StatusOK {
		t.Fatalf("holder set (for commit-confirmed): status=%d body=%s", code, body)
	}
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/commit-confirmed", holderToken, `{"minutes":10}`); code != http.StatusOK {
		t.Fatalf("holder commit-confirmed: status=%d body=%s", code, body)
	}
	t.Cleanup(func() { _ = store.ConfirmCommit() })
	if !store.ConfirmOnly() {
		t.Fatal("premise: want ConfirmOnly=true after REST commit-confirmed")
	}

	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/confirm", otherToken, ""); code != http.StatusConflict {
		t.Errorf("authorized non-holder confirm: status=%d, want 409 Conflict; body=%s", code, body)
	}
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/commit", otherToken, ""); code != http.StatusConflict {
		t.Errorf("authorized non-holder bare commit (ConfirmOnly): status=%d, want 409 Conflict; body=%s", code, body)
	}
	if code, body = doPost(authzUIDReadOnly, "/api/v1/config/confirm", "", ""); code != http.StatusForbidden {
		t.Errorf("unauthorized read-only confirm (pending): status=%d, want 403 Forbidden; body=%s", code, body)
	}
	if !store.IsConfirmPending() {
		t.Fatal("rejected non-holder/unauthorized confirms must not clear pending window")
	}
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/confirm", holderToken, ""); code != http.StatusOK {
		t.Fatalf("holder confirm: status=%d, want 200 OK; body=%s", code, body)
	}
	if store.IsConfirmPending() {
		t.Fatal("holder confirm must clear the pending window")
	}

	// Also exercise holder bare /commit in ConfirmOnly mode.
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/set", holderToken, `{"input":"system host-name rest-bare-confirm-19071"}`); code != http.StatusOK {
		t.Fatalf("holder set (for bare confirm): status=%d body=%s", code, body)
	}
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/commit-confirmed", holderToken, `{"minutes":10}`); code != http.StatusOK {
		t.Fatalf("holder commit-confirmed (for bare confirm): status=%d body=%s", code, body)
	}
	if code, body = doPost(authzUIDSuperuser, "/api/v1/config/commit", holderToken, ""); code != http.StatusOK {
		t.Fatalf("holder bare commit (ConfirmOnly): status=%d, want 200 OK; body=%s", code, body)
	}
	if store.IsConfirmPending() {
		t.Fatal("holder bare commit (ConfirmOnly) must clear the pending window")
	}
	if got := store.ActiveConfig().System.HostName; got != "rest-bare-confirm-19071" {
		t.Fatalf("active host-name = %q, want rest-bare-confirm-19071", got)
	}
}
