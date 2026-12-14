package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19606: GET and POST /api/v1/config/diff on a node1 store must expand `${node}`
// groups as node1, reporting port-restart for node1-only interface MTU edits
// and no changes for node0-only edits.
func TestConfigDiffUsesStoreNodeIDOnNode1_19606(t *testing.T) {
	usePasswdFixture(t)
	clusterCfg := `
groups {
    node0 {
        system {
            host-name fw-n0;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        system {
            host-name fw-n1;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`
	store := authzStore(t, clusterCfg)
	store.SetNodeID(1)
	_, base := authzServer(t, Config{
		Addr:         "127.0.0.1:8080",
		Store:        store,
		PeerLookupFn: fixedPeerUID(0),
	})

	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}

	hc := &http.Client{Timeout: 5 * time.Second}
	getDiff := func() ConfigDiffResponse {
		t.Helper()
		resp, err := hc.Get(base + "/api/v1/config/diff")
		if err != nil {
			t.Fatalf("GET /api/v1/config/diff: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/config/diff status = %d", resp.StatusCode)
		}
		var env struct {
			Success bool               `json:"success"`
			Data    ConfigDiffResponse `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			t.Fatalf("decode GET diff: %v", err)
		}
		return env.Data
	}
	postDiff := func(body []byte) ConfigDiffResponse {
		t.Helper()
		resp, err := hc.Post(base+"/api/v1/config/diff", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST /api/v1/config/diff: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/v1/config/diff status = %d", resp.StatusCode)
		}
		var env struct {
			Success bool               `json:"success"`
			Data    ConfigDiffResponse `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
			t.Fatalf("decode POST diff: %v", err)
		}
		return env.Data
	}

	// 1. Node1-only MTU change: MUST report port-restart on node1.
	if err := store.Set([]string{"groups", "node1", "interfaces", "ge-0/0/0", "mtu", "9000"}); err != nil {
		t.Fatalf("Set node1 mtu: %v", err)
	}
	if d := getDiff(); d.Impact == nil || d.Impact.MaxImpact != config.ImpactPortRestart {
		t.Fatalf("#19606: GET /api/v1/config/diff on node1 for node1 MTU edit = %+v, want port-restart", d.Impact)
	}
	if d := postDiff([]byte(`{}`)); d.Impact == nil || d.Impact.MaxImpact != config.ImpactPortRestart {
		t.Fatalf("#19606: POST /api/v1/config/diff on node1 for node1 MTU edit = %+v, want port-restart", d.Impact)
	}

	// 2. Revert node1 and edit node0-only MTU: MUST report ImpactNone on node1 (no false alarm).
	if err := store.Rollback(0); err != nil {
		t.Fatalf("Rollback(0): %v", err)
	}
	if err := store.Set([]string{"groups", "node0", "interfaces", "ge-0/0/0", "mtu", "9000"}); err != nil {
		t.Fatalf("Set node0 mtu: %v", err)
	}
	if d := getDiff(); d.Impact == nil || d.Impact.MaxImpact != config.ImpactNone || len(d.Impact.Changes) != 0 {
		t.Fatalf("#19606: GET /api/v1/config/diff on node1 for node0-only MTU edit = %+v, want none", d.Impact)
	}
	if d := postDiff([]byte(`{}`)); d.Impact == nil || d.Impact.MaxImpact != config.ImpactNone || len(d.Impact.Changes) != 0 {
		t.Fatalf("#19606: POST /api/v1/config/diff on node1 for node0-only MTU edit = %+v, want none", d.Impact)
	}
}
