package ddns

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestSurfaceAResetWithdrawalUnpinnedCloudflareSameProcess19288 is the
// decisive #19288 test: within a SINGLE process (no restart), Reconcile
// publishes an A record through an unpinned Cloudflare provider (auto-minted
// install-id), then WithdrawForReset withdraws it through the fake Cloudflare
// API. Pre-fix WithdrawForReset bypassed providerWithInstallID and built the
// backend with InstallID="", so DeleteLease classified the minted row as
// cfTagOtherXPF, issued 0 DELETEs, returned nil, and emptied the ownership
// store while leaving the A record published. Post-fix deleted==1 and the
// record is removed before ownership is cleared.
func TestSurfaceAResetWithdrawalUnpinnedCloudflareSameProcess19288(t *testing.T) {
	logs := captureWarn16086(t)
	fake := newCFFakeAPI(t)
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
	now := time.Unix(1_700_000_000, 0)
	m := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })

	const fqdn = "wan.example.net"
	prov := cfUnpinnedProvider19287(fake, srv, "")
	sc := cfSurfaceAScope19287(fqdn, prov)
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}

	if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("Reconcile publish: %v", err)
	}
	if fake.posted != 1 || len(fake.records) != 1 {
		t.Fatalf("setup: expected 1 published record, posted=%d records=%d", fake.posted, len(fake.records))
	}

	if err := m.WithdrawForReset(context.Background(), catalog); err != nil {
		t.Fatalf("#19288: WithdrawForReset failed for unpinned Cloudflare provider: %v", err)
	}
	if fake.deleted != 1 {
		t.Fatalf("#19288: WithdrawForReset deleted=%d, want 1 (unpinned Cloudflare row must be deleted)", fake.deleted)
	}
	if len(fake.records) != 0 {
		t.Fatalf("#19288: Cloudflare still holds %d record(s) after WithdrawForReset", len(fake.records))
	}
	if got := len(m.state.all()); got != 0 {
		t.Fatalf("ownership store retained %d record(s) after successful withdrawal", got)
	}
	if strings.Contains(logs.String(), "value-scoped fallback") {
		t.Fatalf("#19288: WithdrawForReset must match our own minted tag, not fallback: %s", logs.String())
	}
	if err := CheckStateEmpty(statePath); err != nil {
		t.Fatalf("CheckStateEmpty after WithdrawForReset: %v", err)
	}
	if err := EraseStateIfEmpty(statePath); err != nil {
		t.Fatalf("EraseStateIfEmpty after WithdrawForReset: %v", err)
	}
}

// TestSurfaceAResetWithdrawalUnpinnedCloudflareAfterRestart19288 verifies
// #19287 + #19288 together: after a daemon restart on the same state file,
// WithdrawForReset still resolves the persisted install-id and deletes the
// Cloudflare record before zeroize clears the store.
func TestSurfaceAResetWithdrawalUnpinnedCloudflareAfterRestart19288(t *testing.T) {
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

	m1 := newCFProductionSurfaceAManager19287(statePath, nowFn)
	if err := m1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("m1 Reconcile: %v", err)
	}

	// Simulate restart, then factory-reset withdrawal.
	m2 := newCFProductionSurfaceAManager19287(statePath, nowFn)
	if err := m2.WithdrawForReset(context.Background(), catalog); err != nil {
		t.Fatalf("#19287/#19288: post-restart WithdrawForReset failed: %v", err)
	}
	if fake.deleted != 1 || len(fake.records) != 0 {
		t.Fatalf("#19287/#19288: post-restart WithdrawForReset deleted=%d remaining=%d, want 1/0", fake.deleted, len(fake.records))
	}
	if err := CheckStateEmpty(statePath); err != nil {
		t.Fatalf("CheckStateEmpty: %v", err)
	}
}

// TestSurfaceAResetWithdrawalUnmatchedCloudflareFailsClosed19288 pins the
// fail-closed contract of #19288: if Cloudflare holds an xpf-managed record
// at the exact owned (FQDN, type, content) whose instance tag does NOT match
// this manager's ownership proof (e.g. a pre-fix state file missing its
// persisted install-id), WithdrawForReset MUST return an error and MUST NOT
// drop ownership or authorize zeroize. Conversely, when our own tagged row
// coexists with another install's row, WithdrawForReset deletes only ours
// and succeeds.
func TestSurfaceAResetWithdrawalUnmatchedCloudflareFailsClosed19288(t *testing.T) {
	const fqdn = "wan.example.net"
	const addr = "203.0.113.5"

	t.Run("unmatched xpf-managed row fails closed and keeps ownership", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
		prov := cfUnpinnedProvider19287(fake, srv, "")
		catalog := map[string]*config.DDNSProvider{prov.Name: prov}

		// Seed Cloudflare with a row stamped by an unknown/lost install-id.
		otherTag := otherInstanceTag16086(t, srv)
		otherID := fake.seedRecordTTLComment("A", fqdn, addr, 300, otherTag)

		// Stage a pre-fix ownership record on disk with NO install_id / install_ids.
		scope := ScopeKey{Family: FamilyV4, Interface: "ge-0/0/0", Unit: 0, PolicyID: prov.Name, FQDN: fqdn}
		owned := ownedRecord{
			Family:             4,
			Identity:           surfaceAIdentity,
			FQDN:               fqdn,
			ForwardType:        "A",
			TTL:                300,
			AddrText:           addr,
			BackendFingerprint: backendFingerprint(prov),
		}.withScope(scope)
		writeResetState10769(t, statePath, owned)

		now := time.Unix(1_700_000_000, 0)
		m := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })

		err := m.WithdrawForReset(context.Background(), catalog)
		if err == nil {
			t.Fatal("#19288: WithdrawForReset MUST fail closed when only an unmatched xpf-managed Cloudflare row exists")
		}
		if !strings.Contains(err.Error(), "unmatched xpf-managed") {
			t.Fatalf("#19288: unexpected error text: %v", err)
		}
		if fake.deleted != 0 {
			t.Fatalf("#19288: unmatched row must not be deleted, deleted=%d", fake.deleted)
		}
		if _, ok := fake.records[otherID]; !ok {
			t.Fatal("#19288: unmatched xpf-managed row vanished")
		}
		if got := len(m.state.all()); got != 1 {
			t.Fatalf("#19288: fail-closed reset must retain ownership, got %d records", got)
		}
		if err := CheckStateEmpty(statePath); err == nil {
			t.Fatal("#19288: CheckStateEmpty must reject retained ownership after failed withdrawal")
		}
	})

	t.Run("coexisting own row and other install row deletes only own row", func(t *testing.T) {
		fake := newCFFakeAPI(t)
		srv := httptest.NewServer(fake.handler())
		defer srv.Close()

		statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
		now := time.Unix(1_700_000_000, 0)
		m := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })

		prov := cfUnpinnedProvider19287(fake, srv, "")
		sc := cfSurfaceAScope19287(fqdn, prov)
		catalog := map[string]*config.DDNSProvider{prov.Name: prov}

		// Another independent install already has a row at the same FQDN+IP.
		otherID := fake.seedRecordTTLComment("A", fqdn, addr, 300, otherInstanceTag16086(t, srv))

		if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver(addr), nil, catalog); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if len(fake.records) != 2 {
			t.Fatalf("setup: expected 2 coexisting rows, got %d", len(fake.records))
		}

		if err := m.WithdrawForReset(context.Background(), catalog); err != nil {
			t.Fatalf("#19288: WithdrawForReset with coexisting own+other rows should succeed: %v", err)
		}
		if fake.deleted != 1 || len(fake.records) != 1 {
			t.Fatalf("#19288: expected only own row deleted, deleted=%d remaining=%d", fake.deleted, len(fake.records))
		}
		if _, ok := fake.records[otherID]; !ok {
			t.Fatal("#19288: WithdrawForReset deleted another install's coexisting row")
		}
	})
}

// TestSurfaceAResetWithdrawalCloudflareHAPeer19288 verifies factory-reset
// withdrawal on an HA peer that took over an unpinned Cloudflare record using
// the shared ClusterInstallIdentity.
func TestSurfaceAResetWithdrawalCloudflareHAPeer19288(t *testing.T) {
	fake := newCFFakeAPI(t)
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	nowFn := func() time.Time { return now }
	const fqdn = "wan.example.net"
	prov := cfUnpinnedProvider19287(fake, srv, "")
	sc := cfSurfaceAScope19287(fqdn, prov)
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}
	clusterID := ClusterInstallIdentity{ClusterID: 3, Secret: "ha-reset-shared-secret"}

	node0 := newCFProductionSurfaceAManager19287(filepath.Join(t.TempDir(), "n0.json"), nowFn)
	node0.SetClusterInstallIdentity(clusterID)
	if err := node0.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("node0 publish: %v", err)
	}

	state1 := filepath.Join(t.TempDir(), "n1.json")
	node1 := newCFProductionSurfaceAManager19287(state1, nowFn)
	node1.SetClusterInstallIdentity(clusterID)
	if err := node1.Reconcile(context.Background(), []SurfaceAScope{sc}, fixedObserver("203.0.113.5"), nil, catalog); err != nil {
		t.Fatalf("node1 takeover: %v", err)
	}
	if err := node1.WithdrawForReset(context.Background(), catalog); err != nil {
		t.Fatalf("#19288: HA peer WithdrawForReset failed: %v", err)
	}
	if fake.deleted != 1 || len(fake.records) != 0 {
		t.Fatalf("#19288: HA peer WithdrawForReset deleted=%d remaining=%d, want 1/0", fake.deleted, len(fake.records))
	}
	if err := CheckStateEmpty(state1); err != nil {
		t.Fatalf("CheckStateEmpty: %v", err)
	}
}
