package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19603: GET /api/v1/config must capture the tree-derived strong ETag and
// compiled active body atomically from one store snapshot before evaluating
// If-None-Match, so concurrent commits and rollbacks can never pair generation
// A's ETag with generation B's body.
func TestConfigHandlerAtomicETagAndBodyAcrossConcurrentCommitsAndRollbacks_19603(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, `
system {
    host-name gen-a;
}
`)
	srv, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		PeerLookupFn: fixedPeerUID(0),
	})

	// Capture canonical strong ETags for gen-a and gen-b.
	etagA := store.ActiveETag()
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "gen-b"}); err != nil {
		t.Fatalf("Set gen-b: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit gen-b: %v", err)
	}
	etagB := store.ActiveETag()
	if etagA == "" || etagB == "" || etagA == etagB {
		t.Fatalf("expected distinct non-empty ETags: A=%q B=%q", etagA, etagB)
	}
	wantHostForETag := map[string]string{
		etagA: "gen-a",
		etagB: "gen-b",
	}

	// Verify If-None-Match honors the single-snapshot ETag for both states.
	hc := &http.Client{}
	req304, _ := http.NewRequest(http.MethodGet, base+"/api/v1/config", nil)
	req304.Header.Set("If-None-Match", etagB)
	resp304, err := hc.Do(req304)
	if err != nil {
		t.Fatalf("GET If-None-Match(B): %v", err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match(B) status = %d, want 304", resp304.StatusCode)
	}

	// Interleave commits and rollback-to-1 commits while concurrent GETs hit
	// configHandler; every HTTP 200 response must pair an ETag with the exact
	// matching generation's body.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan string, 16)

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				req := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
				if i%3 == 0 {
					req.Header.Set("If-None-Match", etagA)
				}
				rec := httptest.NewRecorder()
				srv.configHandler(rec, req)
				res := rec.Result()
				gotETag := res.Header.Get("ETag")
				if res.StatusCode == http.StatusNotModified {
					res.Body.Close()
					if gotETag != etagA {
						select {
						case errCh <- "304 returned wrong ETag " + gotETag:
						default:
						}
						return
					}
					continue
				}
				if res.StatusCode != http.StatusOK {
					res.Body.Close()
					select {
					case errCh <- "unexpected status " + res.Status:
					default:
					}
					return
				}
				var env struct {
					Success bool          `json:"success"`
					Data    config.Config `json:"data"`
				}
				err := json.NewDecoder(res.Body).Decode(&env)
				res.Body.Close()
				if err != nil {
					select {
					case errCh <- "decode failed: " + err.Error():
					default:
					}
					return
				}
				wantHost, ok := wantHostForETag[gotETag]
				if !ok || env.Data.System.HostName != wantHost {
					select {
					case errCh <- "mismatched ETag/body pair: etag=" + gotETag + " host=" + env.Data.System.HostName + " want=" + wantHost:
					default:
					}
					return
				}
			}
		}(g)
	}

	for iter := 0; iter < 40; iter++ {
		if err := store.Rollback(1); err != nil {
			t.Fatalf("Rollback(1) iter %d: %v", iter, err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit iter %d: %v", iter, err)
		}
	}
	close(stop)
	wg.Wait()

	select {
	case msg := <-errCh:
		t.Fatalf("#19603: %s", msg)
	default:
	}

	// Also verify gated snapshot capture (restConfigReadSnapshots) serves the
	// captured ActiveCfg + Primary ETag rather than re-reading a later active.
	_, snapTree, _, _ := store.ShowConfigSnapshot("active")
	snapCfg, snapETag := store.ActiveConfigAndETag()
	snapHost := snapCfg.System.HostName
	// Mutate live store to the opposite generation.
	if err := store.Rollback(1); err != nil {
		t.Fatalf("Rollback(1) for gated check: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit for gated check: %v", err)
	}
	req := withRESTConfigReadSnapshots(
		httptest.NewRequest(http.MethodGet, "/api/v1/config", nil),
		restConfigReadSnapshots{
			Primary:   snapTree,
			ActiveCfg: snapCfg,
			Present:   true,
		},
	)
	rec := httptest.NewRecorder()
	srv.configHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gated configHandler status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("ETag"); got != snapETag {
		t.Fatalf("gated ETag = %q, want captured %q", got, snapETag)
	}
	var env struct {
		Success bool          `json:"success"`
		Data    config.Config `json:"data"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&env); err != nil {
		t.Fatalf("decode gated response: %v", err)
	}
	if env.Data.System.HostName != snapHost {
		t.Fatalf("#19603: gated configHandler returned live host %q instead of captured snapshot host %q",
			env.Data.System.HostName, snapHost)
	}
	if liveETag := configstore.ConfigTreeETag(store.ActiveTree()); liveETag == snapETag {
		t.Fatalf("premise: live ETag should differ from captured snapshot ETag")
	}
}
