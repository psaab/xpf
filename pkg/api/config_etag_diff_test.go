package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/routing"
)

const etagTestBaseConfig = `
system {
    host-name etag-box;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
`

func TestConfigETagAndIfMatch412(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, etagTestBaseConfig)
	_, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		PeerLookupFn: fixedPeerUID(0),
		CommitFn: func(_ context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitWithDescriptionGenAs(authority, comment, gen)
		},
	})

	hc := &http.Client{Timeout: 5 * time.Second}

	// 1. GET /api/v1/config returns deterministic strong ETag.
	resp, err := hc.Get(base + "/api/v1/config")
	if err != nil {
		t.Fatalf("GET /api/v1/config: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/config status = %d", resp.StatusCode)
	}
	etag1 := resp.Header.Get("ETag")
	if len(etag1) < 10 || etag1[0] != '"' || etag1[len(etag1)-1] != '"' {
		t.Fatalf("expected strong quoted ETag, got %q", etag1)
	}

	// 1b. GET /api/v1/config/status must NOT emit ETag (ungated plumbing probe).
	stResp, err := hc.Get(base + "/api/v1/config/status")
	if err != nil {
		t.Fatalf("GET /api/v1/config/status: %v", err)
	}
	stResp.Body.Close()
	if got := stResp.Header.Get("ETag"); got != "" {
		t.Fatalf("GET /api/v1/config/status must not emit ETag, got %q", got)
	}

	// 1c. Representation-scoped ETags differ across formats/paths on /config/show.
	showSetResp, err := hc.Get(base + "/api/v1/config/show?target=active&format=set")
	if err != nil {
		t.Fatalf("GET /config/show set: %v", err)
	}
	showSetResp.Body.Close()
	showJSONResp, err := hc.Get(base + "/api/v1/config/show?target=active&format=json")
	if err != nil {
		t.Fatalf("GET /config/show json: %v", err)
	}
	showJSONResp.Body.Close()
	if showSetResp.Header.Get("ETag") == "" || showSetResp.Header.Get("ETag") == showJSONResp.Header.Get("ETag") {
		t.Fatalf("expected distinct ETags for set (%q) vs json (%q)", showSetResp.Header.Get("ETag"), showJSONResp.Header.Get("ETag"))
	}

	// 2. If-None-Match with matching ETag returns 304 Not Modified.
	req304, _ := http.NewRequest(http.MethodGet, base+"/api/v1/config", nil)
	req304.Header.Set("If-None-Match", etag1)
	resp304, err := hc.Do(req304)
	if err != nil {
		t.Fatalf("GET If-None-Match: %v", err)
	}
	resp304.Body.Close()
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match status = %d, want 304", resp304.StatusCode)
	}

	// 3. Enter config mode.
	enterReq, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/enter", nil)
	enterResp, err := hc.Do(enterReq)
	if err != nil {
		t.Fatalf("enter: %v", err)
	}
	var enterEnv struct {
		Success bool `json:"success"`
		Data    struct {
			SessionID string `json:"session_id"`
		} `json:"data"`
	}
	_ = json.NewDecoder(enterResp.Body).Decode(&enterEnv)
	enterResp.Body.Close()
	sessID := enterEnv.Data.SessionID
	if sessID == "" {
		t.Fatal("empty session_id")
	}

	// 4. Stale If-Match on /config/set returns 412 with structured PreconditionFailedData.
	setBody := []byte(`{"input":"system host-name updated-box"}`)
	reqStale, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set", bytes.NewReader(setBody))
	reqStale.Header.Set("Content-Type", "application/json")
	reqStale.Header.Set(restConfigSessionHeader, sessID)
	reqStale.Header.Set("If-Match", `"0000000000000000000000000000000000000000000000000000000000000000"`)
	respStale, err := hc.Do(reqStale)
	if err != nil {
		t.Fatalf("set stale: %v", err)
	}
	var pfEnv struct {
		Success bool                   `json:"success"`
		Error   string                 `json:"error"`
		Data    PreconditionFailedData `json:"data"`
	}
	_ = json.NewDecoder(respStale.Body).Decode(&pfEnv)
	respStale.Body.Close()
	if respStale.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match status = %d, want 412", respStale.StatusCode)
	}
	if pfEnv.Data.Current != etag1 {
		t.Fatalf("412 Data.Current = %q, want %q", pfEnv.Data.Current, etag1)
	}

	// 5. Weak ETag in If-Match is rejected per RFC 9110 strong comparison.
	reqWeak, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set", bytes.NewReader(setBody))
	reqWeak.Header.Set("Content-Type", "application/json")
	reqWeak.Header.Set(restConfigSessionHeader, sessID)
	reqWeak.Header.Set("If-Match", "W/"+etag1)
	respWeak, err := hc.Do(reqWeak)
	if err != nil {
		t.Fatalf("set weak: %v", err)
	}
	respWeak.Body.Close()
	if respWeak.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("weak If-Match status = %d, want 412", respWeak.StatusCode)
	}

	// 5b. Multi-header If-Match with an empty first header and wrong second header must fail 412 (never bypassed).
	reqMulti, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set", bytes.NewReader(setBody))
	reqMulti.Header.Set("Content-Type", "application/json")
	reqMulti.Header.Set(restConfigSessionHeader, sessID)
	reqMulti.Header.Add("If-Match", "")
	reqMulti.Header.Add("If-Match", `"deadbeef"`)
	respMulti, err := hc.Do(reqMulti)
	if err != nil {
		t.Fatalf("set multi If-Match: %v", err)
	}
	respMulti.Body.Close()
	if respMulti.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("multi-header stale If-Match status = %d, want 412", respMulti.StatusCode)
	}

	// 6. Matching strong If-Match succeeds and emits updated candidate ETag.
	reqOK, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/set", bytes.NewReader(setBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set(restConfigSessionHeader, sessID)
	reqOK.Header.Set("If-Match", etag1)
	respOK, err := hc.Do(reqOK)
	if err != nil {
		t.Fatalf("set ok: %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("matching If-Match status = %d, want 200", respOK.StatusCode)
	}
	etagCand := respOK.Header.Get("ETag")
	if etagCand == "" || etagCand == etag1 {
		t.Fatalf("candidate ETag did not advance: old=%q new=%q", etag1, etagCand)
	}

	// 7. GET /api/v1/config/diff classifies hostname edit as hot-snapshot.
	diffResp, err := hc.Get(base + "/api/v1/config/diff")
	if err != nil {
		t.Fatalf("GET /api/v1/config/diff: %v", err)
	}
	var diffEnv struct {
		Success bool               `json:"success"`
		Data    ConfigDiffResponse `json:"data"`
	}
	_ = json.NewDecoder(diffResp.Body).Decode(&diffEnv)
	diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusOK || !diffEnv.Success {
		t.Fatalf("GET /api/v1/config/diff status=%d env=%+v", diffResp.StatusCode, diffEnv)
	}
	if diffEnv.Data.Impact == nil || diffEnv.Data.Impact.MaxImpact != config.ImpactHotSnapshot {
		t.Fatalf("unexpected impact plan: %+v", diffEnv.Data.Impact)
	}

	// 8. Commit with matching active ETag succeeds and advances active ETag.
	commitReq, _ := http.NewRequest(http.MethodPost, base+"/api/v1/config/commit", nil)
	commitReq.Header.Set(restConfigSessionHeader, sessID)
	commitReq.Header.Set("If-Match", etag1)
	commitResp, err := hc.Do(commitReq)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	commitResp.Body.Close()
	if commitResp.StatusCode != http.StatusOK {
		t.Fatalf("commit status = %d, want 200", commitResp.StatusCode)
	}
	etag2 := commitResp.Header.Get("ETag")
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("active ETag did not advance after commit: old=%q new=%q", etag1, etag2)
	}
}

func TestEphemeralRIBRESTEndpoints(t *testing.T) {
	usePasswdFixture(t)
	store := authzStore(t, etagTestBaseConfig)
	eph := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
		MinTTL: time.Second,
		MaxTTL: time.Hour,
	})
	t.Cleanup(eph.Close)

	_, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		EphemeralRIB: eph,
		PeerLookupFn: fixedPeerUID(0),
	})

	hc := &http.Client{Timeout: 5 * time.Second}

	// Register source.
	putReq, _ := http.NewRequest(http.MethodPut, base+"/api/v1/routing/ephemeral/sources/anycast-agent",
		bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":30}`)))
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := hc.Do(putReq)
	if err != nil {
		t.Fatalf("PUT source: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT source status = %d, want 200", putResp.StatusCode)
	}

	// Upsert route.
	pushReq, _ := http.NewRequest(http.MethodPost, base+"/api/v1/routing/ephemeral/sources/anycast-agent/routes",
		bytes.NewReader([]byte(`{"routes":[{"prefix":"198.51.100.10/32","next_hop":"10.0.0.2","metric":5}]}`)))
	pushReq.Header.Set("Content-Type", "application/json")
	pushResp, err := hc.Do(pushReq)
	if err != nil {
		t.Fatalf("POST routes: %v", err)
	}
	pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusOK {
		t.Fatalf("POST routes status = %d, want 200", pushResp.StatusCode)
	}

	// Query source detail.
	getResp, err := hc.Get(base + "/api/v1/routing/ephemeral/sources/anycast-agent")
	if err != nil {
		t.Fatalf("GET source: %v", err)
	}
	var detailEnv struct {
		Success bool                  `json:"success"`
		Data    EphemeralSourceDetail `json:"data"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&detailEnv)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || len(detailEnv.Data.Routes) != 1 || !detailEnv.Data.Routes[0].Active {
		t.Fatalf("GET source unexpected: status=%d env=%+v", getResp.StatusCode, detailEnv)
	}

	// Delete source.
	delReq, _ := http.NewRequest(http.MethodDelete, base+"/api/v1/routing/ephemeral/sources/anycast-agent", nil)
	delResp, err := hc.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE source: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE source status = %d, want 200", delResp.StatusCode)
	}

	// Oversized ttl_seconds exceeding config.MaxDurationSeconds must be rejected with 400 (no int64 overflow, #8642).
	overflowReq, _ := http.NewRequest(http.MethodPut, base+"/api/v1/routing/ephemeral/sources/overflow-agent",
		bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":9223372037}`)))
	overflowReq.Header.Set("Content-Type", "application/json")
	overflowResp, err := hc.Do(overflowReq)
	if err != nil {
		t.Fatalf("PUT oversized ttl_seconds: %v", err)
	}
	overflowResp.Body.Close()
	if overflowResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT oversized ttl_seconds status = %d, want 400", overflowResp.StatusCode)
	}
}

func TestPostConfigDiffAndEphemeralRIBRBACDenial(t *testing.T) {
	usePasswdFixture(t)
	rbacCfg := `
system {
    host-name rbac-diff-box;
    login {
        class deny-cmd {
            permissions [ view configure ];
            deny-commands "^show configuration";
        }
        class deny-sec {
            permissions [ view configure ];
            deny-configuration "^security";
        }
        class ro-only {
            permissions [ view ];
        }
        user opsuser {
            class deny-cmd;
        }
    }
}
security {
    policies {
        default-policy deny-all;
    }
}
`
	// 1. deny-commands "^show configuration" must deny POST /api/v1/config/diff (403)
	// AND command-restricted class must fail closed (403) on ephemeral RIB mutations.
	eph := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{MinTTL: time.Second, MaxTTL: time.Hour})
	t.Cleanup(eph.Close)
	storeCmd := authzStore(t, rbacCfg)
	_, baseCmd := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        storeCmd,
		EphemeralRIB: eph,
		PeerLookupFn: fixedPeerUID(4242), // opsuser -> class deny-cmd
	})
	hc := &http.Client{Timeout: 5 * time.Second}

	diffReq, _ := http.NewRequest(http.MethodPost, baseCmd+"/api/v1/config/diff", bytes.NewReader([]byte(`{}`)))
	diffReq.Header.Set("Content-Type", "application/json")
	diffResp, err := hc.Do(diffReq)
	if err != nil {
		t.Fatalf("POST /config/diff deny-cmd: %v", err)
	}
	diffResp.Body.Close()
	if diffResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /config/diff under deny-commands status = %d, want 403", diffResp.StatusCode)
	}

	ephReq, _ := http.NewRequest(http.MethodPut, baseCmd+"/api/v1/routing/ephemeral/sources/agent1",
		bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":30}`)))
	ephReq.Header.Set("Content-Type", "application/json")
	ephResp, err := hc.Do(ephReq)
	if err != nil {
		t.Fatalf("PUT ephemeral deny-cmd: %v", err)
	}
	ephResp.Body.Close()
	if ephResp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT ephemeral under command-restricted class status = %d, want 403", ephResp.StatusCode)
	}

	// 2. deny-configuration "^security" must deny POST /api/v1/config/diff (both {} and inline candidate).
	rbacCfgSec := `
system {
    host-name rbac-diff-box;
    login {
        class deny-sec {
            permissions [ view configure ];
            deny-configuration "^security";
        }
        user opsuser {
            class deny-sec;
        }
    }
}
security {
    policies {
        default-policy deny-all;
    }
}
`
	storeSec := authzStore(t, rbacCfgSec)
	_, baseSec := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        storeSec,
		PeerLookupFn: fixedPeerUID(4242), // opsuser -> class deny-sec
	})
	for _, body := range []string{
		`{}`,
		`{"candidate":"system { host-name x; }\n"}`,
		`{"candidate":"system { host-name x; }"}{}`,
		`{}{}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, baseSec+"/api/v1/config/diff", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("POST /config/diff deny-sec (%s): %v", body, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /config/diff (%s) under deny-configuration ^security status = %d, want 403", body, resp.StatusCode)
		}
	}

	// 3. read-only class (PermView only, no PermConfig) denied on ephemeral RIB mutations (403).
	rbacCfgRO := `
system {
    host-name rbac-ro-box;
    login {
        class ro-only {
            permissions [ view ];
        }
        user opsuser {
            class ro-only;
        }
    }
}
`
	storeRO := authzStore(t, rbacCfgRO)
	_, baseRO := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        storeRO,
		EphemeralRIB: eph,
		PeerLookupFn: fixedPeerUID(4242),
	})
	roReq, _ := http.NewRequest(http.MethodPut, baseRO+"/api/v1/routing/ephemeral/sources/agent2",
		bytes.NewReader([]byte(`{"preference":120,"ttl_seconds":30}`)))
	roReq.Header.Set("Content-Type", "application/json")
	roResp, err := hc.Do(roReq)
	if err != nil {
		t.Fatalf("PUT ephemeral ro-only: %v", err)
	}
	roResp.Body.Close()
	if roResp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT ephemeral under read-only class status = %d, want 403", roResp.StatusCode)
	}
}
