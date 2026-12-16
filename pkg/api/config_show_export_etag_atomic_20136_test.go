package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// TestConfigShowAndExportAtomicETagAcrossConcurrentCommits_20136 verifies that
// GET /api/v1/config/show and GET /api/v1/config/export derive both their
// rendered body and their strong ETag from one immutable ConfigTree snapshot
// on the unpriced (superuser / empty-class) path across concurrent commits,
// rollbacks, and candidate-absent states (#20136).
func TestConfigShowAndExportAtomicETagAcrossConcurrentCommits_20136(t *testing.T) {
	store := authzStore(t, `
system {
    host-name gen-a;
}
`)
	srv := &Server{store: store}

	_, treeA, _, _ := store.ShowConfigSnapshot("active")
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "gen-b"}); err != nil {
		t.Fatalf("Set gen-b: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit gen-b: %v", err)
	}
	store.ExitConfigure()
	_, treeB, _, _ := store.ShowConfigSnapshot("active")

	type probeCase struct {
		name    string
		url     string
		variant string
		handler func(http.ResponseWriter, *http.Request)
	}
	cases := []probeCase{
		{"show_text", "/api/v1/config/show?target=active&format=text", "show|active|text|", srv.configShowHandler},
		{"show_set", "/api/v1/config/show?target=active&format=set", "show|active|set|", srv.configShowHandler},
		{"show_json", "/api/v1/config/show?target=active&format=json", "show|active|json|", srv.configShowHandler},
		{"show_xml", "/api/v1/config/show?target=active&format=xml", "show|active|xml|", srv.configShowHandler},
		{"show_inheritance", "/api/v1/config/show?target=active&format=inheritance", "show|active|inheritance|", srv.configShowHandler},
		{"export_set", "/api/v1/config/export?format=set", "export|set", srv.configExportHandler},
		{"export_text", "/api/v1/config/export?format=text", "export|text", srv.configExportHandler},
		{"export_json", "/api/v1/config/export?format=json", "export|json", srv.configExportHandler},
		{"export_xml", "/api/v1/config/export?format=xml", "export|xml", srv.configExportHandler},
	}

	wantHostByCaseAndETag := make([]map[string]string, len(cases))
	etagAByCase := make([]string, len(cases))
	for idx, tc := range cases {
		etagA := configstore.ConfigTreeETagVariant(treeA, tc.variant)
		etagB := configstore.ConfigTreeETagVariant(treeB, tc.variant)
		if etagA == "" || etagB == "" || etagA == etagB {
			t.Fatalf("%s: expected distinct non-empty ETags, got A=%q B=%q", tc.name, etagA, etagB)
		}
		etagAByCase[idx] = etagA
		wantHostByCaseAndETag[idx] = map[string]string{
			etagA: "gen-a",
			etagB: "gen-b",
		}
	}

	// Candidate-absent check: when not in configure mode, target=candidate must
	// pair the empty body with the nil-tree ETag (distinct from active's ETag).
	recNoCand := httptest.NewRecorder()
	srv.configShowHandler(recNoCand, httptest.NewRequest(http.MethodGet, "/api/v1/config/show?target=candidate&format=set", nil))
	if recNoCand.Code != http.StatusOK {
		t.Fatalf("candidate-absent show status = %d, want 200", recNoCand.Code)
	}
	wantEmptyCandETag := configstore.ConfigTreeETagVariant(nil, "show|candidate|set|")
	if got := recNoCand.Header().Get("ETag"); got != wantEmptyCandETag {
		t.Fatalf("candidate-absent ETag = %q, want nil-tree ETag %q", got, wantEmptyCandETag)
	}
	var emptyEnv struct {
		Success bool         `json:"success"`
		Data    TextResponse `json:"data"`
	}
	if err := json.NewDecoder(recNoCand.Body).Decode(&emptyEnv); err != nil {
		t.Fatalf("decode candidate-absent response: %v", err)
	}
	if emptyEnv.Data.Output != "" {
		t.Fatalf("candidate-absent output = %q, want empty", emptyEnv.Data.Output)
	}

	// Concurrent commits and rollbacks while readers hammer show/export across
	// all formats on the unpriced superuser path.
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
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
				cIdx := (i + id) % len(cases)
				tc := cases[cIdx]
				req := httptest.NewRequest(http.MethodGet, tc.url, nil)
				if i%4 == 0 {
					req.Header.Set("If-None-Match", etagAByCase[cIdx])
				}
				rec := httptest.NewRecorder()
				tc.handler(rec, req)
				res := rec.Result()
				gotETag := res.Header.Get("ETag")
				if res.StatusCode == http.StatusNotModified {
					res.Body.Close()
					if gotETag != etagAByCase[cIdx] {
						select {
						case errCh <- tc.name + ": 304 wrong ETag " + gotETag:
						default:
						}
						return
					}
					continue
				}
				if res.StatusCode != http.StatusOK {
					res.Body.Close()
					select {
					case errCh <- tc.name + ": unexpected status " + res.Status:
					default:
					}
					return
				}
				var env struct {
					Success bool         `json:"success"`
					Data    TextResponse `json:"data"`
				}
				err := json.NewDecoder(res.Body).Decode(&env)
				res.Body.Close()
				if err != nil {
					select {
					case errCh <- tc.name + ": decode failed: " + err.Error():
					default:
					}
					return
				}
				wantHost, ok := wantHostByCaseAndETag[cIdx][gotETag]
				if !ok || !strings.Contains(env.Data.Output, wantHost) {
					select {
					case errCh <- tc.name + ": mismatched ETag/body pair: etag=" + gotETag + " wantHost=" + wantHost + " output=" + env.Data.Output:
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
	store.ExitConfigure()

	select {
	case msg := <-errCh:
		t.Fatalf("#20136: %s", msg)
	default:
	}
}
