package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestExitConfigDelayedResponsePreservesReplacementSession_19947 pins #19947:
// a delayed ExitConfig response for session A must not clear a replacement
// session B (or an ABA re-installed A, or an unrelated cached default when
// ExitConfig used WithSession override), while normal matching exits still
// clear the cached token and failed exits preserve it.
func TestExitConfigDelayedResponsePreservesReplacementSession_19947(t *testing.T) {
	t.Run("delayed exit A does not erase replacement B", func(t *testing.T) {
		exitEntered := make(chan string, 1)
		releaseExit := make(chan struct{})
		var mu sync.Mutex
		var observedSetSession string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/config/exit":
				exitEntered <- r.Header.Get(ConfigSessionHeader)
				<-releaseExit
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]string{"status": "ok"}})
			case "/api/v1/config/enter":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]string{"status": "ok", "session_id": "session-B"}})
			case "/api/v1/config/set":
				mu.Lock()
				observedSetSession = r.Header.Get(ConfigSessionHeader)
				mu.Unlock()
				w.Header().Set("ETag", `"etag-b"`)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.SetSession("session-A")

		exitDone := make(chan error, 1)
		go func() {
			exitDone <- c.ExitConfig(context.Background())
		}()

		if got := <-exitEntered; got != "session-A" {
			t.Fatalf("exit request sent session %q, want session-A", got)
		}

		// Install replacement session B while exit A is still in flight.
		sessB, err := c.EnterConfig(context.Background())
		if err != nil {
			t.Fatalf("EnterConfig: %v", err)
		}
		if sessB != "session-B" || c.Session() != "session-B" {
			t.Fatalf("EnterConfig installed %q (cached %q), want session-B", sessB, c.Session())
		}

		// Release delayed exit A response.
		close(releaseExit)
		if err := <-exitDone; err != nil {
			t.Fatalf("ExitConfig A: %v", err)
		}

		if got := c.Session(); got != "session-B" {
			t.Fatalf("delayed exit A erased replacement session: cached = %q, want session-B", got)
		}
		if _, err := c.SetConfig(context.Background(), "system host-name after-b"); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
		mu.Lock()
		gotHeader := observedSetSession
		mu.Unlock()
		if gotHeader != "session-B" {
			t.Fatalf("subsequent SetConfig sent X-Config-Session %q, want session-B", gotHeader)
		}
	})

	t.Run("delayed exit A does not erase ABA re-installed A", func(t *testing.T) {
		exitEntered := make(chan struct{}, 1)
		releaseExit := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			exitEntered <- struct{}{}
			<-releaseExit
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.SetSession("session-A")

		exitDone := make(chan error, 1)
		go func() {
			exitDone <- c.ExitConfig(context.Background())
		}()
		<-exitEntered
		c.SetSession("")
		c.SetSession("session-A") // new revision with same token string
		close(releaseExit)
		if err := <-exitDone; err != nil {
			t.Fatalf("ExitConfig: %v", err)
		}
		if got := c.Session(); got != "session-A" {
			t.Fatalf("delayed exit erased newer revision of session-A: got %q", got)
		}
	})

	t.Run("override exit leaves unrelated default intact, matching exit clears, failed exit preserves", func(t *testing.T) {
		failExit := false
		var lastSent string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lastSent = r.Header.Get(ConfigSessionHeader)
			w.Header().Set("Content-Type", "application/json")
			if failExit {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "boom"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		}))
		defer srv.Close()

		c := New(srv.URL)
		c.SetSession("session-default")

		// Request-specific override for a different session must not clear default.
		if err := c.ExitConfig(context.Background(), WithSession("session-other")); err != nil {
			t.Fatalf("ExitConfig override: %v", err)
		}
		if lastSent != "session-other" {
			t.Fatalf("override sent %q, want session-other", lastSent)
		}
		if got := c.Session(); got != "session-default" {
			t.Fatalf("override exit cleared unrelated default session: got %q", got)
		}

		// Failed exit must preserve cached default.
		failExit = true
		if err := c.ExitConfig(context.Background()); err == nil {
			t.Fatal("expected error on failing exit")
		}
		if got := c.Session(); got != "session-default" {
			t.Fatalf("failed exit cleared default session: got %q", got)
		}

		// Normal matching exit clears cached default.
		failExit = false
		if err := c.ExitConfig(context.Background()); err != nil {
			t.Fatalf("matching ExitConfig: %v", err)
		}
		if got := c.Session(); got != "" {
			t.Fatalf("matching exit did not clear cached session: got %q", got)
		}
	})
}
