package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
)

// TestCommitAndCommitConfirmedETagReceipt_19946 pins #19946: REST commit and
// commit-confirmed responses must stamp the ETag from the promoted tree's
// CommitReceipt rather than re-reading mutable Store.ActiveETag after callback
// return. A competing promotion B landing after A's promotion must not leak B's
// ETag onto A's HTTP 200 reply, while a subsequent fresh GET /api/v1/config
// returns B's ETag. Also verifies the confirm-only control and 412 behavior.
func TestCommitAndCommitConfirmedETagReceipt_19946(t *testing.T) {
	usePasswdFixture(t)

	const competingConfigB = `
system {
    host-name competing-promotion-b-19946;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.199.46.2/24;
            }
        }
    }
}
`

	t.Run("Commit uses receipt ETag despite competing promotion B", func(t *testing.T) {
		store := authzStore(t, etagTestBaseConfig)
		var etagA, etagB string
		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			PeerLookupFn: fixedPeerUID(0),
			CommitReceiptFn: func(_ context.Context, authority configstore.CommitAuthority, comment string) (configstore.CommitReceipt, error) {
				_, gen, err := store.CompileCandidateGen()
				if err != nil {
					return configstore.CommitReceipt{}, err
				}
				receipt, err := store.CommitWithDescriptionGenReceiptAs(authority, comment, gen)
				if err != nil {
					return configstore.CommitReceipt{}, err
				}
				etagA = receipt.ETag
				if receipt.Compiled != nil {
					receipt.Compiled.Warnings = append(receipt.Compiled.Warnings, "commit-A-warning-19946")
				}
				// Simulate competing promotion B landing after A released applySem
				// and before the HTTP handler writes the response headers.
				if _, err := store.SyncApply(competingConfigB, nil); err != nil {
					return configstore.CommitReceipt{}, err
				}
				etagB = store.ActiveETag()
				return receipt, nil
			},
		})

		hc := &http.Client{Timeout: 5 * time.Second}
		sess := restEnterConfigSession(t, hc, base)
		reqSet, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set",
			bytes.NewBufferString(`{"input":"system host-name commit-a-19946"}`))
		reqSet.Header.Set("Content-Type", "application/json")
		reqSet.Header.Set("X-Config-Session", sess)
		respSet, err := hc.Do(reqSet)
		if err != nil {
			t.Fatalf("POST /config/set: %v", err)
		}
		respSet.Body.Close()
		if respSet.StatusCode != http.StatusOK {
			t.Fatalf("POST /config/set status = %d", respSet.StatusCode)
		}

		// Stale If-Match must still return 412 before invoking CommitReceiptFn.
		req412, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/commit", nil)
		req412.Header.Set("X-Config-Session", sess)
		req412.Header.Set("If-Match", `"stale-etag-19946"`)
		resp412, err := hc.Do(req412)
		if err != nil {
			t.Fatalf("POST /config/commit 412: %v", err)
		}
		resp412.Body.Close()
		if resp412.StatusCode != http.StatusPreconditionFailed {
			t.Fatalf("stale If-Match status = %d, want 412", resp412.StatusCode)
		}

		reqCommit, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/commit", nil)
		reqCommit.Header.Set("X-Config-Session", sess)
		respCommit, err := hc.Do(reqCommit)
		if err != nil {
			t.Fatalf("POST /config/commit: %v", err)
		}
		defer respCommit.Body.Close()
		if respCommit.StatusCode != http.StatusOK {
			t.Fatalf("POST /config/commit status = %d, want 200", respCommit.StatusCode)
		}
		if etagA == "" || etagB == "" || etagA == etagB {
			t.Fatalf("precondition failed: etagA=%q etagB=%q must be distinct non-empty ETags", etagA, etagB)
		}
		if got := respCommit.Header.Get("ETag"); got != etagA {
			t.Fatalf("commit response ETag = %q, want commit A ETag %q (must not borrow competing B %q)", got, etagA, etagB)
		}
		var env struct {
			Success bool `json:"success"`
			Data    struct {
				Status   string   `json:"status"`
				Warnings []string `json:"warnings"`
			} `json:"data"`
		}
		if err := json.NewDecoder(respCommit.Body).Decode(&env); err != nil {
			t.Fatalf("decode commit body: %v", err)
		}
		if len(env.Data.Warnings) == 0 || env.Data.Warnings[len(env.Data.Warnings)-1] != "commit-A-warning-19946" {
			t.Fatalf("commit warnings = %v, want commit-A-warning-19946 preserved", env.Data.Warnings)
		}

		// Subsequent fresh read must observe B's ETag.
		respGet, err := hc.Get(base + "/api/v1/config")
		if err != nil {
			t.Fatalf("GET /api/v1/config: %v", err)
		}
		respGet.Body.Close()
		if got := respGet.Header.Get("ETag"); got != etagB {
			t.Fatalf("fresh GET /api/v1/config ETag = %q, want competing B ETag %q", got, etagB)
		}
	})

	t.Run("CommitConfirmed uses receipt ETag despite competing promotion B", func(t *testing.T) {
		store := authzStore(t, etagTestBaseConfig)
		var etagA, etagB string
		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			PeerLookupFn: fixedPeerUID(0),
			CommitConfirmedReceiptFn: func(_ context.Context, authority configstore.CommitAuthority, minutes int) (configstore.CommitReceipt, error) {
				_, gen, err := store.CompileCandidateGen()
				if err != nil {
					return configstore.CommitReceipt{}, err
				}
				_, _, _, confirmGen := store.RollbackTargetForArm()
				receipt, err := store.CommitConfirmedGenAndConfirmReceiptAs(authority, minutes, gen, confirmGen)
				if err != nil {
					return configstore.CommitReceipt{}, err
				}
				etagA = receipt.ETag
				if _, err := store.SyncApply(competingConfigB, nil); err != nil {
					return configstore.CommitReceipt{}, err
				}
				etagB = store.ActiveETag()
				return receipt, nil
			},
		})

		hc := &http.Client{Timeout: 5 * time.Second}
		sess := restEnterConfigSession(t, hc, base)
		reqSet, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set",
			bytes.NewBufferString(`{"input":"system host-name confirm-a-19946"}`))
		reqSet.Header.Set("Content-Type", "application/json")
		reqSet.Header.Set("X-Config-Session", sess)
		respSet, err := hc.Do(reqSet)
		if err != nil {
			t.Fatalf("POST /config/set: %v", err)
		}
		respSet.Body.Close()

		reqCC, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/commit-confirmed",
			bytes.NewBufferString(`{"minutes":5}`))
		reqCC.Header.Set("Content-Type", "application/json")
		reqCC.Header.Set("X-Config-Session", sess)
		respCC, err := hc.Do(reqCC)
		if err != nil {
			t.Fatalf("POST /config/commit-confirmed: %v", err)
		}
		respCC.Body.Close()
		if respCC.StatusCode != http.StatusOK {
			t.Fatalf("POST /config/commit-confirmed status = %d, want 200", respCC.StatusCode)
		}
		if etagA == "" || etagB == "" || etagA == etagB {
			t.Fatalf("precondition failed: etagA=%q etagB=%q must be distinct non-empty ETags", etagA, etagB)
		}
		if got := respCC.Header.Get("ETag"); got != etagA {
			t.Fatalf("commit-confirmed response ETag = %q, want commit A ETag %q (must not borrow competing B %q)", got, etagA, etagB)
		}

		respGet, err := hc.Get(base + "/api/v1/config")
		if err != nil {
			t.Fatalf("GET /api/v1/config: %v", err)
		}
		respGet.Body.Close()
		if got := respGet.Header.Get("ETag"); got != etagB {
			t.Fatalf("fresh GET /api/v1/config ETag = %q, want competing B ETag %q", got, etagB)
		}
	})

	t.Run("Confirm-only control returns store-captured ETag without invoking CommitReceiptFn", func(t *testing.T) {
		store := authzStore(t, etagTestBaseConfig)
		called := false
		_, base := authzServer(t, Config{
			Addr:         "127.0.0.1:8080",
			Store:        store,
			PeerLookupFn: fixedPeerUID(0),
			CommitReceiptFn: func(_ context.Context, _ configstore.CommitAuthority, _ string) (configstore.CommitReceipt, error) {
				called = true
				return configstore.CommitReceipt{}, nil
			},
		})
		hc := &http.Client{Timeout: 5 * time.Second}
		sess := restEnterConfigSession(t, hc, base)
		if err := store.SetFromInputAs(sess, "system host-name confirm-only-19946"); err != nil {
			t.Fatalf("SetFromInputAs: %v", err)
		}
		if _, err := store.CommitConfirmed(5); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		wantETag := store.ActiveETag()

		reqConfirm, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/commit", nil)
		reqConfirm.Header.Set("X-Config-Session", sess)
		respConfirm, err := hc.Do(reqConfirm)
		if err != nil {
			t.Fatalf("POST /config/commit (confirm-only): %v", err)
		}
		respConfirm.Body.Close()
		if respConfirm.StatusCode != http.StatusOK {
			t.Fatalf("confirm-only status = %d, want 200", respConfirm.StatusCode)
		}
		if called {
			t.Fatal("confirm-only branch must not invoke CommitReceiptFn")
		}
		if got := respConfirm.Header.Get("ETag"); got != wantETag {
			t.Fatalf("confirm-only ETag = %q, want %q", got, wantETag)
		}
	})
}

func restEnterConfigSession(t *testing.T, hc *http.Client, base string) string {
	t.Helper()
	resp, err := hc.Post(base+"/api/v1/config/enter", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /config/enter: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /config/enter status = %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			SessionID string `json:"session_id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatalf("decode enter: %v", err)
	}
	if env.Data.SessionID == "" {
		t.Fatal("empty session_id from /config/enter")
	}
	return env.Data.SessionID
}
