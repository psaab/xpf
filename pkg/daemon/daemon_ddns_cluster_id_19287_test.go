package daemon

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
)

func TestClusterInstallIdentityForConfig19287(t *testing.T) {
	if got := clusterInstallIdentityForConfig(nil); got != (ddns.ClusterInstallIdentity{}) {
		t.Fatalf("nil config must yield zero identity, got %+v", got)
	}
	if got := clusterInstallIdentityForConfig(&config.Config{}); got != (ddns.ClusterInstallIdentity{}) {
		t.Fatalf("standalone config must yield zero identity, got %+v", got)
	}
	cfg := &config.Config{}
	cfg.Chassis.Cluster = &config.ClusterConfig{
		ClusterID:             9,
		ControlLinkAuthKey:    config.NewSecret("primary-psk"),
		ControlLinkAuthKeyAlt: config.NewSecret("alt-psk"),
	}
	got := clusterInstallIdentityForConfig(cfg)
	want := ddns.ClusterInstallIdentity{
		ClusterID: 9,
		Secret:    "primary-psk",
		AltSecret: "alt-psk",
	}
	if got != want {
		t.Fatalf("clusterInstallIdentityForConfig = %+v, want %+v", got, want)
	}
	id1 := ddns.DeriveClusterInstallID(got.ClusterID, got.Secret, "cf")
	id2 := ddns.DeriveClusterInstallID(got.ClusterID, got.Secret, "cf")
	alt := ddns.DeriveClusterInstallID(got.ClusterID, got.AltSecret, "cf")
	if len(id1) != 32 || id1 != id2 {
		t.Fatalf("derived cluster install-id must be deterministic 32-hex, got %q vs %q", id1, id2)
	}
	if alt == id1 || len(alt) != 32 {
		t.Fatalf("alt secret must derive distinct 32-hex install-id, got %q vs %q", alt, id1)
	}
}

// TestDaemonWithdrawDDNSForResetWiresClusterIdentity19287 exercises
// d.withdrawDDNSForReset() on a fresh Daemon BEFORE any reconcile has run:
// node0 publishes an unpinned Cloudflare record using the shared cluster PSK,
// then a fresh Daemon whose SurfaceAManager has NEVER had
// SetClusterInstallIdentity called runs withdrawDDNSForReset(). The ownership
// record on disk deliberately omits install_id so ONLY daemon_apply_reset.go
// wiring clusterInstallIdentityForConfig(cfg) into d.surfaceA.mgr lets
// WithdrawForReset derive the matching tag and delete the Cloudflare row.
// Reverting that single line in daemon_apply_reset.go turns this test RED.
func TestDaemonWithdrawDDNSForResetWiresClusterIdentity19287(t *testing.T) {
	isolateFactoryResetOwnershipPaths(t)

	type cfRec struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
		Comment string `json:"comment"`
	}
	records := map[string]cfRec{}
	deleted := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(res any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": res})
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			ok([]map[string]string{{"id": "Z1", "name": "example.net"}})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/Z1/dns_records":
			var out []cfRec
			for _, rec := range records {
				if rec.Name == r.URL.Query().Get("name") && rec.Type == r.URL.Query().Get("type") {
					out = append(out, rec)
				}
			}
			ok(out)
		case r.Method == http.MethodPost && r.URL.Path == "/zones/Z1/dns_records":
			var rec cfRec
			_ = json.NewDecoder(r.Body).Decode(&rec)
			rec.ID = "rec1"
			records[rec.ID] = rec
			ok(rec)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/Z1/dns_records/"):
			id := strings.TrimPrefix(r.URL.Path, "/zones/Z1/dns_records/")
			delete(records, id)
			deleted++
			ok(map[string]string{"id": id})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	// Step 1: publish from a manager configured with cluster identity (node0).
	pubState := filepath.Join(t.TempDir(), "pub.json")
	pubMgr := ddns.NewSurfaceAManagerForTesting(pubState, nil, time.Now)
	pubMgr.SetCheckIPRootCAsForTesting(roots)
	pubMgr.SetClusterInstallIdentity(ddns.ClusterInstallIdentity{
		ClusterID: 9,
		Secret:    "daemon-reset-cluster-psk",
	})
	prov := &config.DDNSProvider{
		Name:     "cf",
		Backend:  "cloudflare",
		APIToken: config.NewSecret("tok-daemon"),
		Zone:     "example.net",
		Server:   srv.URL,
	}
	sc := ddns.SurfaceAScope{
		Key: ddns.ScopeKey{
			Family:    ddns.FamilyV4,
			Interface: "reth0",
			Unit:      0,
			PolicyID:  "cf",
			FQDN:      "wan.example.net",
		},
		FQDN:     "wan.example.net",
		TTL:      300,
		Source:   ddns.AddressSourceInterface,
		Provider: prov,
	}
	obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
		return ddns.AddressObservation{Addr: netip.MustParseAddr("203.0.113.5"), Source: ddns.AddressSourceInterface}, true
	}
	if err := pubMgr.Reconcile(context.Background(), []ddns.SurfaceAScope{sc}, obs, nil, map[string]*config.DDNSProvider{"cf": prov}); err != nil {
		t.Fatalf("publish via pubMgr: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("setup: expected 1 published Cloudflare row, got %d", len(records))
	}

	// Copy published state to resetDDNSSurfaceAPath, stripping install_id/install_ids
	// so ONLY Daemon.withdrawDDNSForReset() wiring SetClusterInstallIdentity can match.
	raw, err := os.ReadFile(pubState)
	if err != nil {
		t.Fatalf("read pubState: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal pubState: %v", err)
	}
	delete(doc, "install_ids")
	if recs, ok := doc["records"].([]any); ok {
		for _, item := range recs {
			if m, ok := item.(map[string]any); ok {
				delete(m, "install_id")
			}
		}
	}
	stripped, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal stripped state: %v", err)
	}
	if err := os.WriteFile(resetDDNSSurfaceAPath, stripped, 0o600); err != nil {
		t.Fatalf("write resetDDNSSurfaceAPath: %v", err)
	}

	// Step 2: construct a fresh Daemon with committed cluster + Cloudflare config
	// and a fresh SurfaceAManager that has NEVER run Reconcile.
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	cfgText := `
chassis {
	cluster {
		cluster-id 9;
		authentication-key daemon-reset-cluster-psk;
	}
}
system {
	services {
		dynamic-dns {
			provider cf {
				backend cloudflare;
				api-token tok-daemon;
				zone example.net;
				server "` + srv.URL + `";
			}
		}
	}
}
`
	if _, err := store.SyncApply(cfgText, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	if cfg := store.ActiveConfig(); cfg == nil || cfg.Chassis.Cluster == nil || cfg.Chassis.Cluster.ControlLinkAuthKey.Reveal() != "daemon-reset-cluster-psk" {
		t.Fatalf("fixture: cluster authentication-key not compiled into ActiveConfig: %+v", cfg)
	}

	resetMgr := ddns.NewSurfaceAManagerForTesting(resetDDNSSurfaceAPath, nil, time.Now)
	resetMgr.SetCheckIPRootCAsForTesting(roots)
	d := &Daemon{
		store:    store,
		surfaceA: surfaceAState{mgr: resetMgr},
	}
	if err := d.withdrawDDNSForReset(); err != nil {
		t.Fatalf("#19287/#19288: fresh Daemon.withdrawDDNSForReset must wire cluster identity and delete row: %v", err)
	}
	if deleted != 1 || len(records) != 0 {
		t.Fatalf("#19287/#19288: expected deleted=1 remaining=0, got deleted=%d remaining=%d", deleted, len(records))
	}
}
