package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func cfUnpinnedProvider19287(fake *cfFakeAPI, srv *httptest.Server, installID string) *config.DDNSProvider {
	return &config.DDNSProvider{
		Name:      "cf",
		Backend:   "cloudflare",
		APIToken:  config.NewSecret(fake.token),
		Zone:      fake.zoneName,
		Server:    srv.URL,
		InstallID: installID,
	}
}

func cfSurfaceAScope19287(fqdn string, p *config.DDNSProvider) SurfaceAScope {
	return SurfaceAScope{
		Key: ScopeKey{
			Family:    FamilyV4,
			Interface: "ge-0/0/0",
			Unit:      0,
			PolicyID:  p.Name,
			FQDN:      fqdn,
		},
		FQDN:     fqdn,
		TTL:      300,
		Source:   AddressSourceInterface,
		Provider: p,
	}
}

func newCFProductionSurfaceAManager19287(statePath string, now func() time.Time) *SurfaceAManager {
	m := newSurfaceAManagerForTesting(statePath, nil, now)
	m.newBackend = productionSurfaceABackend
	return m
}

// TestCloudflareUnpinnedInstallIDSurvivesRestart19287 verifies #19287 for
// standalone restarts: an unpinned Cloudflare provider persists its minted
// install-id in the durable Surface A state store so after a restart its
// pre-restart rows still classify as cfTagMine — forced refresh does not
// duplicate POST, renumber PATCHes in place with zero stale leak, withdraw
// deletes the record cleanly without fallback, and post-zeroize restart
// mints a fresh install-id.
func TestCloudflareUnpinnedInstallIDSurvivesRestart19287(t *testing.T) {
	logs := captureWarn16086(t)
	fake := newCFFakeAPI(t)
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
	now := time.Unix(1_700_000_000, 0)
	nowFn := func() time.Time { return now }

	const fqdn = "wan.example.net"
	prov := cfUnpinnedProvider19287(fake, srv, "")
	sc := cfSurfaceAScope19287(fqdn, prov)
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}

	// Process 1: publish initial address with unpinned provider.
	m1 := newCFProductionSurfaceAManager19287(statePath, nowFn)
	if err := m1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("initial publish: %v", err)
	}
	if fake.posted != 1 || len(fake.records) != 1 {
		t.Fatalf("#19287: initial publish must POST 1 record, posted=%d records=%d", fake.posted, len(fake.records))
	}
	var initialTag string
	for _, r := range fake.records {
		initialTag = r.Comment
	}
	if !strings.HasPrefix(initialTag, cfInstanceTagPrefix+cfInstanceTagInstall) {
		t.Fatalf("#19287: published row must carry inst/ tag, got %q", initialTag)
	}
	minted1 := m1.providerWithInstallID(prov).InstallID
	if !validInstallID(minted1) {
		t.Fatalf("#19287: minted install-id must be valid, got %q", minted1)
	}
	if prov.InstallID != "" {
		t.Fatalf("#19287: catalog provider must not be mutated, got %q", prov.InstallID)
	}

	// Process 2 (simulated restart on same statePath):
	m2 := newCFProductionSurfaceAManager19287(statePath, nowFn)
	if got := m2.providerWithInstallID(prov).InstallID; got != minted1 {
		t.Fatalf("#19287: restarted manager must reload persisted install-id %q, got %q", minted1, got)
	}

	// Forced refresh with unchanged IP must recognize the pre-restart row as
	// cfTagMine and issue NO duplicate POST.
	m2.ForceRefresh()
	if err := m2.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("post-restart forced refresh: %v", err)
	}
	if fake.posted != 1 || fake.patched != 0 || len(fake.records) != 1 {
		t.Fatalf("#19287: post-restart forced refresh must not duplicate POST: posted=%d patched=%d records=%d",
			fake.posted, fake.patched, len(fake.records))
	}

	// Renumber after restart must PATCH our row in place and leave NO stale old IP.
	if err := m2.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("post-restart renumber: %v", err)
	}
	if fake.patched != 1 || fake.posted != 1 || len(fake.records) != 1 {
		t.Fatalf("#19287: post-restart renumber must PATCH in place with no leak: patched=%d posted=%d records=%d",
			fake.patched, fake.posted, len(fake.records))
	}
	for _, r := range fake.records {
		if r.Content != "203.0.113.9" || r.Comment != initialTag {
			t.Fatalf("#19287: renumbered row mismatch: %+v (want content=203.0.113.9 comment=%q)", r, initialTag)
		}
	}

	// Withdraw after restart (binding removed) must DELETE our row cleanly without fallback.
	if err := m2.Reconcile(context.Background(), nil, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("post-restart withdraw: %v", err)
	}
	if fake.deleted != 1 || len(fake.records) != 0 {
		t.Fatalf("#19287: post-restart withdraw must delete row: deleted=%d records=%d", fake.deleted, len(fake.records))
	}
	if strings.Contains(logs.String(), "value-scoped fallback") {
		t.Fatalf("#19287: post-restart withdraw must use proven ownership, not fallback: %s", logs.String())
	}
	if err := CheckStateEmpty(statePath); err != nil {
		t.Fatalf("state must be empty after withdraw: %v", err)
	}

	// Factory-reset erase removes the state file (including persisted install_ids),
	// so a post-zeroize fresh start mints a new install-id.
	if err := EraseStateIfEmpty(statePath); err != nil {
		t.Fatalf("EraseStateIfEmpty: %v", err)
	}
	m3 := newCFProductionSurfaceAManager19287(statePath, nowFn)
	minted3 := m3.providerWithInstallID(prov).InstallID
	if !validInstallID(minted3) || minted3 == minted1 {
		t.Fatalf("#19287: post-zeroize restart must mint a fresh install-id != %q, got %q", minted1, minted3)
	}
}

// TestCloudflareUnpinnedHAPeerTakeoverAndIsolation19287 verifies #19287 for HA
// failover: two peers with separate local state files and unpinned Cloudflare
// config share a deterministic cluster-derived install-id, so peer takeover
// classifies peer-published rows as cfTagMine (no duplicate POST, clean
// renumber and withdraw), while an unrelated cluster on the SAME Cloudflare
// zone still classifies as cfTagOtherXPF.
func TestCloudflareUnpinnedHAPeerTakeoverAndIsolation19287(t *testing.T) {
	logs := captureWarn16086(t)
	fake := newCFFakeAPI(t)
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	nowFn := func() time.Time { return now }
	const fqdn = "wan.example.net"
	prov := cfUnpinnedProvider19287(fake, srv, "")
	sc := cfSurfaceAScope19287(fqdn, prov)
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}

	clusterA := ClusterInstallIdentity{ClusterID: 1, Secret: "cluster-a-shared-psk-0123456789"}
	clusterB := ClusterInstallIdentity{ClusterID: 1, Secret: "cluster-b-other-psk-9876543210"}

	// Node 0 publishes while PRIMARY.
	node0 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "node0.json"), nowFn)
	node0.SetClusterInstallIdentity(clusterA)
	if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("node0 publish: %v", err)
	}
	if fake.posted != 1 || len(fake.records) != 1 {
		t.Fatalf("node0 publish: posted=%d records=%d", fake.posted, len(fake.records))
	}

	// Failover to Node 1 (brand-new empty local state file, same cluster identity).
	node1 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "node1.json"), nowFn)
	node1.SetClusterInstallIdentity(clusterA)
	if err := node1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("node1 takeover publish: %v", err)
	}
	if fake.posted != 1 || fake.patched != 0 || len(fake.records) != 1 {
		t.Fatalf("#19287: HA peer takeover with same IP must adopt peer row without duplicate POST: posted=%d patched=%d records=%d",
			fake.posted, fake.patched, len(fake.records))
	}

	// Node 1 renumbers to new IP — must PATCH node0's row in place.
	if err := node1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("node1 renumber: %v", err)
	}
	if fake.patched != 1 || fake.posted != 1 || len(fake.records) != 1 {
		t.Fatalf("#19287: HA peer renumber must PATCH in place: patched=%d posted=%d records=%d",
			fake.patched, fake.posted, len(fake.records))
	}

	// Independent Cluster B on the SAME Cloudflare zone (even with same ClusterID=1,
	// different secret) MUST still treat Cluster A's row as cfTagOtherXPF.
	other := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "other.json"), nowFn)
	other.SetClusterInstallIdentity(clusterB)
	if err := other.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("other cluster publish: %v", err)
	}
	if fake.posted != 2 || len(fake.records) != 2 {
		t.Fatalf("#19287: unrelated cluster must POST its own row alongside, posted=%d records=%d", fake.posted, len(fake.records))
	}
	if err := other.Reconcile(context.Background(), nil, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("other cluster withdraw: %v", err)
	}
	if fake.deleted != 1 || len(fake.records) != 1 {
		t.Fatalf("#19287: unrelated cluster withdraw must delete only its own row, deleted=%d records=%d", fake.deleted, len(fake.records))
	}

	// Node 1 withdraws — must delete Cluster A's remaining row cleanly.
	if err := node1.Reconcile(context.Background(), nil, fixedObserver("203.0.113.9"), nil, catalog); err != nil {
		t.Fatalf("node1 withdraw: %v", err)
	}
	if fake.deleted != 2 || len(fake.records) != 0 {
		t.Fatalf("#19287: HA peer withdraw must delete cluster row: deleted=%d records=%d", fake.deleted, len(fake.records))
	}
	if strings.Contains(logs.String(), "value-scoped fallback") {
		t.Fatalf("#19287: HA peer withdraw must not use fallback: %s", logs.String())
	}
}

// TestCloudflareInstallIDTransitionAndKeyRotation19287 covers the #19287
// transition acceptance criteria: publishing with install-id X, then running
// UpsertLease(renumber) and DeleteLease with install-id Y (when Y is an
// explicit operator pin or a rolled HA cluster key that knows prior own ID X)
// cleanly migrates the tag, removes stale X rows, and withdraws without
// violating #16585 isolation against unrelated installs.
func TestCloudflareInstallIDTransitionAndKeyRotation19287(t *testing.T) {
	const fqdn = "wan.example.net"
	const pinnedY = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	t.Run("operator pins explicit install-id after unpinned publish: renumber migrates and cleans stale row", func(t *testing.T) {
		logs := captureWarn16086(t)
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "state.json")
		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }

		unpinned := cfUnpinnedProvider19287(fake, srv, "")
		m1 := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if err := m1.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, unpinned)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": unpinned}); err != nil {
			t.Fatalf("unpinned publish: %v", err)
		}

		// Operator now pins explicit install-id Y and restarts.
		pinned := cfUnpinnedProvider19287(fake, srv, pinnedY)
		m2 := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if got := m2.providerWithInstallID(pinned).InstallID; got != pinnedY {
			t.Fatalf("explicit install-id must take precedence over persisted mint: got %q want %q", got, pinnedY)
		}
		// Renumber under pinned Y: must POST new IP with tag(Y) and DELETE stale tag(X).
		if err := m2.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, pinned)}, fixedObserver("203.0.113.9"), nil, map[string]*config.DDNSProvider{"cf": pinned}); err != nil {
			t.Fatalf("renumber under pinned Y: %v", err)
		}
		if len(fake.records) != 1 || fake.deleted != 1 {
			t.Fatalf("#19287: renumber after pinning Y must clean stale X row, records=%d deleted=%d", len(fake.records), fake.deleted)
		}
		wantTagY := cfInstanceTag(cfOwnerID(pinned))
		for _, r := range fake.records {
			if r.Content != "203.0.113.9" || r.Comment != wantTagY {
				t.Fatalf("#19287: live row must migrate to tag(Y): got %+v want content=203.0.113.9 comment=%q", r, wantTagY)
			}
		}
		// Withdraw removes the live tag(Y) row.
		if err := m2.Reconcile(context.Background(), nil, fixedObserver("203.0.113.9"), nil, map[string]*config.DDNSProvider{"cf": pinned}); err != nil {
			t.Fatalf("withdraw under pinned Y: %v", err)
		}
		if len(fake.records) != 0 || fake.deleted != 2 {
			t.Fatalf("#19287: withdraw under Y must delete live row, records=%d deleted=%d", len(fake.records), fake.deleted)
		}
		if strings.Contains(logs.String(), "value-scoped fallback") {
			t.Fatalf("#19287: transition cleanup must not need fallback: %s", logs.String())
		}
	})

	t.Run("direct withdraw after pinning explicit install-id removes prior unpinned row", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "state.json")
		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }

		unpinned := cfUnpinnedProvider19287(fake, srv, "")
		m1 := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if err := m1.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, unpinned)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": unpinned}); err != nil {
			t.Fatalf("unpinned publish: %v", err)
		}

		pinned := cfUnpinnedProvider19287(fake, srv, pinnedY)
		m2 := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if err := m2.Reconcile(context.Background(), nil, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": pinned}); err != nil {
			t.Fatalf("withdraw after pin change: %v", err)
		}
		if len(fake.records) != 0 || fake.deleted != 1 {
			t.Fatalf("#19287: withdraw after pinning Y must delete prior X row, records=%d deleted=%d", len(fake.records), fake.deleted)
		}
	})

	t.Run("HA rolling control-link-auth-key rotation migrates tag on unchanged IP before AltSecret drops", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }
		prov := cfUnpinnedProvider19287(fake, srv, "")
		sc := cfSurfaceAScope19287(fqdn, prov)
		catalog := map[string]*config.DDNSProvider{"cf": prov}

		node0 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "n0.json"), nowFn)
		node0.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "old-cluster-psk"})
		if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node0 publish: %v", err)
		}

		// Node 1 takes over on the SAME IP while rolling to new-cluster-psk (AltSecret=old-cluster-psk).
		// UpsertLease must migrate the proven cfTagPriorMine row comment in place via PATCH.
		state1 := filepath.Join(t.TempDir(), "n1.json")
		node1 := newCFProductionSurfaceAManager19287(state1, nowFn)
		node1.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "new-cluster-psk", AltSecret: "old-cluster-psk"})
		if err := node1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node1 same-IP takeover during rotation: %v", err)
		}
		if fake.posted != 1 || fake.patched != 1 || len(fake.records) != 1 {
			t.Fatalf("#19287: key rotation same-IP takeover must PATCH comment in place (no dup POST): posted=%d patched=%d records=%d",
				fake.posted, fake.patched, len(fake.records))
		}
		newProv := *prov
		newProv.InstallID = DeriveClusterInstallID(7, "new-cluster-psk", prov.Name)
		wantNewTag := cfInstanceTag(cfOwnerID(&newProv))
		for _, r := range fake.records {
			if r.Comment != wantNewTag {
				t.Fatalf("#19287: same-IP rotation must migrate comment to %q, got %q", wantNewTag, r.Comment)
			}
		}

		// Drop AltSecret WITHOUT any renumber: withdraw and WithdrawForReset must still own the row!
		node1.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "new-cluster-psk"})
		if err := node1.WithdrawForReset(context.Background(), catalog); err != nil {
			t.Fatalf("#19287/#19288: WithdrawForReset after dropping AltSecret (no renumber) failed: %v", err)
		}
		if len(fake.records) != 0 || fake.deleted != 1 {
			t.Fatalf("#19287: post-rotation WithdrawForReset must delete migrated row: records=%d deleted=%d", len(fake.records), fake.deleted)
		}
	})

	t.Run("Node 0 in-place key rotation migrates unchanged IP before Node 1 post-rotation failover", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }
		prov := cfUnpinnedProvider19287(fake, srv, "")
		sc := cfSurfaceAScope19287(fqdn, prov)
		catalog := map[string]*config.DDNSProvider{"cf": prov}

		node0 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "n0.json"), nowFn)
		node0.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "key-v1"})
		if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node0 publish: %v", err)
		}

		// Node 0 rotates in place on unchanged IP (within forced-refresh floor).
		// installIDChanged must trigger an immediate reconcile that PATCHes the tag to key-v2.
		node0.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "key-v2", AltSecret: "key-v1"})
		if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node0 in-place rotation reconcile: %v", err)
		}
		if fake.patched != 1 || fake.posted != 1 {
			t.Fatalf("#19287: in-place key rotation must trigger immediate PATCH migration: patched=%d posted=%d", fake.patched, fake.posted)
		}
		// Next pass with unchanged IP and settled key-v2 must skip (no churn).
		if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node0 settled reconcile: %v", err)
		}
		if fake.patched != 1 || fake.posted != 1 {
			t.Fatalf("#19287: settled post-migration pass must skip: patched=%d posted=%d", fake.patched, fake.posted)
		}

		// AltSecret is dropped and Node 1 fails over with ONLY key-v2.
		node1 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "n1.json"), nowFn)
		node1.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 7, Secret: "key-v2"})
		if err := node1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node1 failover reconcile: %v", err)
		}
		if fake.posted != 1 || fake.patched != 1 {
			t.Fatalf("#19287: post-rotation failover must classify migrated row as cfTagMine: posted=%d patched=%d", fake.posted, fake.patched)
		}
		if err := node1.Reconcile(context.Background(), nil, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
			t.Fatalf("node1 withdraw: %v", err)
		}
		if len(fake.records) != 0 || fake.deleted != 1 {
			t.Fatalf("#19287: node1 post-rotation withdraw must delete row: records=%d deleted=%d", len(fake.records), fake.deleted)
		}
	})

	t.Run("standalone to keyed-HA and explicit pin migration on unchanged IP plus redundant prior cleanup", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "state.json")
		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }

		prov := cfUnpinnedProvider19287(fake, srv, "")
		m := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, prov)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": prov}); err != nil {
			t.Fatalf("standalone publish: %v", err)
		}

		// Enable keyed HA on the SAME IP (inside forced-refresh floor).
		m.SetClusterInstallIdentity(ClusterInstallIdentity{ClusterID: 4, Secret: "ha-secret-1"})
		if err := m.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, prov)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": prov}); err != nil {
			t.Fatalf("standalone->HA migration: %v", err)
		}
		if fake.patched != 1 || fake.posted != 1 || len(fake.records) != 1 {
			t.Fatalf("#19287: standalone->HA on unchanged IP must PATCH tag in place: patched=%d posted=%d records=%d", fake.patched, fake.posted, len(fake.records))
		}
		haProv := *prov
		haProv.InstallID = DeriveClusterInstallID(4, "ha-secret-1", prov.Name)
		wantHATag := cfInstanceTag(cfOwnerID(&haProv))
		for _, r := range fake.records {
			if r.Comment != wantHATag {
				t.Fatalf("#19287: expected HA tag %q, got %q", wantHATag, r.Comment)
			}
		}

		// Explicit pin Y with a redundant prior HA-tagged duplicate at the same IP:
		// seeding a second row with tag(Y) alongside the HA row must prune the redundant prior row.
		pinned := cfUnpinnedProvider19287(fake, srv, pinnedY)
		wantPinTag := cfInstanceTag(cfOwnerID(pinned))
		fake.seedRecordTTLComment("A", fqdn, "203.0.113.5", 300, wantPinTag)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, pinned)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": pinned}); err != nil {
			t.Fatalf("pin transition with redundant prior row: %v", err)
		}
		if fake.deleted != 1 || len(fake.records) != 1 {
			t.Fatalf("#19287: redundant cfTagPriorMine duplicate must be pruned when cfTagMine exists: deleted=%d records=%d", fake.deleted, len(fake.records))
		}
		for _, r := range fake.records {
			if r.Comment != wantPinTag {
				t.Fatalf("#19287: surviving row must carry active pin tag %q, got %q", wantPinTag, r.Comment)
			}
		}
	})
}

// TestCloudflareWindow1CrashPreservesPriorInstallID19287 verifies the #5285
// Window-1 crash window during an explicit-pin transition (X -> Y, where X is
// neither in install_ids nor AltSecret): write-ahead persists PriorInstallID=X
// alongside PublishPending=true and InstallID=Y so a crash before UpsertLease
// lands still recovers and cleans up the tag(X) row on restart (and in
// WithdrawForReset).
func TestCloudflareWindow1CrashPreservesPriorInstallID19287(t *testing.T) {
	const fqdn = "wan.example.net"
	const pinX = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const pinY = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	stageWindow1Crash := func(t *testing.T, fake *cfFakeAPI, srv *httptest.Server, statePath string) string {
		t.Helper()
		now := time.Unix(1_700_000_000, 0)
		nowFn := func() time.Time { return now }

		// Step 1: settled publish of 203.0.113.5 under explicit pin X.
		provX := cfUnpinnedProvider19287(fake, srv, pinX)
		m1 := newCFProductionSurfaceAManager19287(statePath, nowFn)
		if err := m1.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, provX)}, fixedObserver("203.0.113.5"), nil, map[string]*config.DDNSProvider{"cf": provX}); err != nil {
			t.Fatalf("initial pin-X publish: %v", err)
		}
		var tagX string
		for _, r := range fake.records {
			tagX = r.Comment
		}

		// Step 2: simulate crash right after write-ahead save for (203.0.113.9, pin Y)
		// before UpsertLease touches Cloudflare (Window 1): write-ahead persists
		// PublishPending=true, AddrText=203.0.113.9, PriorAddrText=203.0.113.5,
		// InstallID=pinY, PriorInstallID=pinX.
		provY := cfUnpinnedProvider19287(fake, srv, pinY)
		m1.newBackend = func(p *config.DDNSProvider, f string, ttl int) (DNSUpdater, error) {
			return failOnUpsertUpdater19287{err: errors.New("simulated timeout after write-ahead")}, nil
		}
		if err := m1.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, provY)}, fixedObserver("203.0.113.9"), nil, map[string]*config.DDNSProvider{"cf": provY}); err == nil {
			t.Fatal("expected simulated wire failure")
		}
		// Verify on-disk state retained PriorInstallID=pinX while pending.
		st, err := loadDDNSState(statePath)
		if err != nil {
			t.Fatalf("loadDDNSState: %v", err)
		}
		recs := st.all()
		if len(recs) != 1 || !recs[0].PublishPending || recs[0].InstallID != pinY || recs[0].PriorInstallID != pinX {
			t.Fatalf("#19287/#5285: expected pending record with InstallID=%q PriorInstallID=%q, got %+v", pinY, pinX, recs)
		}
		return tagX
	}

	t.Run("restart recovery migrates to Y and cleans stale X row", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()
		statePath := filepath.Join(t.TempDir(), "state.json")
		stageWindow1Crash(t, fake, srv, statePath)

		now := time.Unix(1_700_000_010, 0)
		provY := cfUnpinnedProvider19287(fake, srv, pinY)
		m2 := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })
		if err := m2.Reconcile(context.Background(), []SurfaceAScope{cfSurfaceAScope19287(fqdn, provY)}, fixedObserver("203.0.113.9"), nil, map[string]*config.DDNSProvider{"cf": provY}); err != nil {
			t.Fatalf("restart recovery reconcile: %v", err)
		}
		if len(fake.records) != 1 || fake.deleted != 1 {
			t.Fatalf("#19287/#5285: recovery must publish Y and delete stale X row: records=%d deleted=%d", len(fake.records), fake.deleted)
		}
		wantTagY := cfInstanceTag(cfOwnerID(provY))
		for _, r := range fake.records {
			if r.Content != "203.0.113.9" || r.Comment != wantTagY {
				t.Fatalf("#19287/#5285: recovered row mismatch: %+v", r)
			}
		}
		// Confirm-save must clear PublishPending and PriorInstallID.
		st, err := loadDDNSState(statePath)
		if err != nil {
			t.Fatalf("loadDDNSState post-confirm: %v", err)
		}
		recs := st.all()
		if len(recs) != 1 || recs[0].PublishPending || recs[0].PriorInstallID != "" || recs[0].InstallID != pinY {
			t.Fatalf("#19287/#5285: confirm-save must clear PriorInstallID: %+v", recs)
		}
	})

	t.Run("WithdrawForReset on Window-1 crashed state removes live X row", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()
		statePath := filepath.Join(t.TempDir(), "state.json")
		stageWindow1Crash(t, fake, srv, statePath)

		now := time.Unix(1_700_000_010, 0)
		provY := cfUnpinnedProvider19287(fake, srv, pinY)
		m2 := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })
		if err := m2.WithdrawForReset(context.Background(), map[string]*config.DDNSProvider{"cf": provY}); err != nil {
			t.Fatalf("#19287/#19288: WithdrawForReset on Window-1 pending pin transition failed: %v", err)
		}
		if fake.deleted != 1 || len(fake.records) != 0 {
			t.Fatalf("#19287/#19288: WithdrawForReset must delete live tag(X) row: deleted=%d records=%d", fake.deleted, len(fake.records))
		}
	})
}

type failOnUpsertUpdater19287 struct{ err error }

func (f failOnUpsertUpdater19287) UpsertLease(context.Context, LeaseDNSRecord) error { return f.err }
func (f failOnUpsertUpdater19287) DeleteLease(context.Context, LeaseDNSRecord) error { return nil }

// TestDDNSStateCorruptInstallIDsFailClosed19287 verifies that malformed
// install_ids or ownedRecord.install_id entries in the state file trigger
// the existing fail-closed corrupt-state classification.
func TestDDNSStateCorruptInstallIDsFailClosed19287(t *testing.T) {
	t.Run("bad install_ids map entry", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		raw, err := json.Marshal(ddnsStateFile{
			Version:    ddnsStateVersion,
			InstallIDs: map[string]string{"cf": "not-32-hex"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDDNSState(path); !errors.Is(err, errDDNSStateCorrupt) {
			t.Fatalf("malformed install_ids must fail closed as errDDNSStateCorrupt, got %v", err)
		}
	})

	t.Run("bad record install_id", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		raw, err := json.Marshal(ddnsStateFile{
			Version: ddnsStateVersion,
			Records: []ownedRecord{{
				Family:      4,
				Identity:    surfaceAIdentity,
				FQDN:        "wan.example.net",
				ForwardType: "A",
				AddrText:    "203.0.113.5",
				InstallID:   "UPPERCASE00000000000000000000000",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDDNSState(path); !errors.Is(err, errDDNSStateCorrupt) {
			t.Fatalf("malformed record install_id must fail closed as errDDNSStateCorrupt, got %v", err)
		}
	})

	t.Run("bad record prior_install_id", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.json")
		raw, err := json.Marshal(ddnsStateFile{
			Version: ddnsStateVersion,
			Records: []ownedRecord{{
				Family:         4,
				Identity:       surfaceAIdentity,
				FQDN:           "wan.example.net",
				ForwardType:    "A",
				AddrText:       "203.0.113.5",
				InstallID:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				PriorInstallID: "not-valid-hex",
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDDNSState(path); !errors.Is(err, errDDNSStateCorrupt) {
			t.Fatalf("malformed record prior_install_id must fail closed as errDDNSStateCorrupt, got %v", err)
		}
	})
}
