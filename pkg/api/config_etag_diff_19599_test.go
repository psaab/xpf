package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// #19599: GET /api/v1/config/diff must produce distinct strong ETags (and 200
// instead of stale 304) when only a node annotation changes on an all-active
// candidate with an unresolved apply-groups reference, and must surface the
// unresolved expansion warning.
func TestConfigDiffETagDistinguishesAnnotationsOnUnresolvedGroups_19599(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, etagTestBaseConfig)
	_, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		PeerLookupFn: fixedPeerUID(0),
	})

	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.Set([]string{"apply-groups", "undefined-staging-grp"}); err != nil {
		t.Fatalf("Set apply-groups: %v", err)
	}
	if err := store.Annotate([]string{"system"}, "staging-note-alpha"); err != nil {
		t.Fatalf("Annotate alpha: %v", err)
	}

	hc := &http.Client{Timeout: 5 * time.Second}
	fetchDiff := func(ifNoneMatch string) (int, string, ConfigDiffResponse) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+"/api/v1/config/diff", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("GET /api/v1/config/diff: %v", err)
		}
		defer resp.Body.Close()
		var out ConfigDiffResponse
		if resp.StatusCode == http.StatusOK {
			var env struct {
				Success bool               `json:"success"`
				Data    ConfigDiffResponse `json:"data"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			out = env.Data
		}
		return resp.StatusCode, resp.Header.Get("ETag"), out
	}

	status1, etag1, body1 := fetchDiff("")
	if status1 != http.StatusOK || etag1 == "" {
		t.Fatalf("first diff status=%d etag=%q", status1, etag1)
	}
	if !strings.Contains(body1.Diff, "staging-note-alpha") {
		t.Fatalf("first diff missing annotation:\n%s", body1.Diff)
	}
	if body1.Impact == nil || len(body1.Impact.Warnings) == 0 {
		t.Fatalf("#19599: expected unresolved expansion warning in impact response, got %+v", body1.Impact)
	}

	// Change only the annotation on the all-active candidate.
	if err := store.Annotate([]string{"system"}, "staging-note-beta"); err != nil {
		t.Fatalf("Annotate beta: %v", err)
	}

	// Conditional GET with old ETag MUST return 200 (not 304) with a new ETag and body.
	status2, etag2, body2 := fetchDiff(etag1)
	if status2 != http.StatusOK {
		t.Fatalf("#19599: conditional GET after annotation change returned %d, want 200 (stale 304 collision)", status2)
	}
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("#19599: distinct annotation diffs reused strong ETag %q == %q", etag2, etag1)
	}
	if !strings.Contains(body2.Diff, "staging-note-beta") {
		t.Fatalf("second diff missing updated annotation:\n%s", body2.Diff)
	}

	// Control: conditional GET with matching etag2 returns 304.
	status3, _, _ := fetchDiff(etag2)
	if status3 != http.StatusNotModified {
		t.Fatalf("control conditional GET with current ETag returned %d, want 304", status3)
	}
}
