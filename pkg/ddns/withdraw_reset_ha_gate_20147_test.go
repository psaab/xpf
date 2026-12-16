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

func TestSurfaceAStandbyWithdrawForResetPreservesPeerMasterRecord20147(t *testing.T) {
	logs := captureWarn16086(t)
	fake := newCFFakeAPI(t)
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
	now := time.Unix(1_700_000_000, 0)
	m := newCFProductionSurfaceAManager19287(statePath, func() time.Time { return now })
	m.SetClusterInstallIdentity(ClusterInstallIdentity{
		ClusterID: 1,
		Secret:    "shared-ha-cluster-secret-20147",
	})

	prov := cfUnpinnedProvider19287(fake, srv, "")
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}

	scRG1 := cfSurfaceAScope19287("reth1.example.net", prov)
	scRG1.Key.Interface = "reth1"
	scRG1.Key.RGOwner = 1
	scRG2 := cfSurfaceAScope19287("reth2.example.net", prov)
	scRG2.Key.Interface = "reth2"
	scRG2.Key.RGOwner = 2

	// While mastering both RG 1 and RG 2, publish both records.
	masterBoth := func(ScopeKey) bool { return true }
	if err := m.Reconcile(context.Background(), []SurfaceAScope{scRG1, scRG2}, fixedObserver("203.0.113.10"), masterBoth, catalog); err != nil {
		t.Fatalf("Reconcile initial publish: %v", err)
	}
	if len(fake.records) != 2 {
		t.Fatalf("setup: expected 2 Cloudflare records, got %d", len(fake.records))
	}

	// Failover: peer now masters RG 1, while this node still masters RG 2.
	m.SetScopeGate(func(sc ScopeKey) bool {
		return sc.RGOwner == 2
	})

	// Zeroize this node: RG 1 must NOT be wire-deleted (peer still serves it);
	// RG 2 MUST be wire-deleted; local ownership must be empty afterward.
	if err := m.WithdrawForReset(context.Background(), catalog); err != nil {
		t.Fatalf("WithdrawForReset on standby for RG 1: %v", err)
	}
	if fake.deleted != 1 {
		t.Fatalf("Cloudflare deleted = %d, want 1 (only RG 2; RG 1 is served by peer master)", fake.deleted)
	}
	if len(fake.records) != 1 {
		t.Fatalf("Cloudflare remaining records = %d, want 1 (peer-mastered RG 1 record intact)", len(fake.records))
	}
	for _, rec := range fake.records {
		if rec.Name != "reth1.example.net" {
			t.Fatalf("surviving Cloudflare record = %q, want reth1.example.net", rec.Name)
		}
	}
	if got := len(m.state.all()); got != 0 {
		t.Fatalf("local ownership still holds %d records after standby WithdrawForReset", got)
	}
	if err := CheckStateEmpty(statePath); err != nil {
		t.Fatalf("CheckStateEmpty after standby WithdrawForReset: %v", err)
	}
	if !strings.Contains(logs.String(), "reth1.example.net") || !strings.Contains(logs.String(), "peer-mastered HA scope") {
		t.Fatalf("expected Warn log naming skipped peer-mastered row reth1.example.net, got: %s", logs.String())
	}
}

func TestSurfaceBStandbyWithdrawForResetPreservesPeerMasterRecord20147(t *testing.T) {
	up := newFakeUpdater()
	statePath := filepath.Join(t.TempDir(), "dhcp-ddns-state.json")
	isMaster := true
	gate := func(sc ScopeKey) bool {
		return sc.RGOwner != 1 || isMaster
	}
	m := NewManagerForTesting(
		func(_ string, family int, _ time.Time) ([]Lease, error) {
			if family == 4 {
				return []Lease{leaseV4("10.0.1.50", "mac:aa:bb:cc:dd:ee:01", "client-a")}, nil
			}
			return nil, nil
		},
		nil,
		statePath,
		"fake4",
		"",
		"node0",
		time.Now,
		func(*config.DHCPDynamicDNSConfig) (DNSUpdater, error) { return up, nil },
	)
	m.SetScopeGate(gate)
	cfg := &config.DHCPDynamicDNSConfig{
		Enabled:         true,
		Domain:          "example.com",
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
	}
	sc := ScopeKey{Family: FamilyV4, Interface: "reth1", RGOwner: 1}
	if err := m.ReconcileScoped(context.Background(), &config.DHCPServerConfig{DynamicDNS: cfg}, ReconcileOptions{
		Gate:     gate,
		Resolver: func(Lease) (ScopeKey, bool) { return sc, true },
	}); err != nil {
		t.Fatalf("ReconcileScoped publish: %v", err)
	}
	if len(m.state.all()) != 1 {
		t.Fatalf("setup: expected 1 owned lease record, got %d", len(m.state.all()))
	}
	up.deletes = nil

	// Demote RG 1 to standby, then zeroize.
	isMaster = false
	if err := m.WithdrawForReset(context.Background(), &config.DHCPServerConfig{DynamicDNS: cfg}); err != nil {
		t.Fatalf("Surface B WithdrawForReset on standby: %v", err)
	}
	if len(up.deletes) != 0 {
		t.Fatalf("standby Surface B WithdrawForReset issued %d wire delete(s), want 0", len(up.deletes))
	}
	if len(m.state.all()) != 0 {
		t.Fatalf("local Surface B ownership still holds %d records", len(m.state.all()))
	}
}

func TestWithdrawForResetDefersStandbyDeletionUntilOwnedSucceeds20147(t *testing.T) {
	t.Run("surface-b", func(t *testing.T) {
		up := newFakeUpdater()
		statePath := filepath.Join(t.TempDir(), "dhcp-ddns-state.json")
		m := NewManagerForTesting(
			func(_ string, family int, _ time.Time) ([]Lease, error) {
				if family == 4 {
					return []Lease{
						leaseV4("10.0.1.50", "mac:aa:bb:cc:dd:ee:01", "standby-rg1"),
						leaseV4("10.0.2.50", "mac:aa:bb:cc:dd:ee:02", "owned-rg2"),
					}, nil
				}
				return nil, nil
			},
			nil,
			statePath,
			"fake4",
			"",
			"node0",
			time.Now,
			func(*config.DHCPDynamicDNSConfig) (DNSUpdater, error) { return up, nil },
		)
		cfg := &config.DHCPDynamicDNSConfig{
			Enabled:         true,
			Domain:          "example.com",
			Backend:         "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "192.0.2.53:53"},
		}
		if err := m.ReconcileScoped(context.Background(), &config.DHCPServerConfig{DynamicDNS: cfg}, ReconcileOptions{
			Gate: func(ScopeKey) bool { return true },
			Resolver: func(l Lease) (ScopeKey, bool) {
				if l.Address == "10.0.1.50" {
					return ScopeKey{Family: FamilyV4, Interface: "reth1", RGOwner: 1}, true
				}
				return ScopeKey{Family: FamilyV4, Interface: "reth2", RGOwner: 2}, true
			},
		}); err != nil {
			t.Fatalf("ReconcileScoped publish: %v", err)
		}
		if len(m.state.all()) != 2 {
			t.Fatalf("setup: expected 2 owned lease records, got %d", len(m.state.all()))
		}

		// Demote RG 1 to standby while RG 2 remains owned, and fail RG 2's delete.
		m.SetScopeGate(func(sc ScopeKey) bool { return sc.RGOwner == 2 })
		up.failDel["owned-rg2.example.com"] = true

		if err := m.WithdrawForReset(context.Background(), &config.DHCPServerConfig{DynamicDNS: cfg}); err == nil {
			t.Fatal("WithdrawForReset must fail when owned RG 2 delete fails")
		}
		// Both RG 1 (skipped standby) and RG 2 (failed owned) MUST remain in m.state.
		if got := len(m.state.all()); got != 2 {
			t.Fatalf("aborted WithdrawForReset prematurely dropped standby row: remaining = %d, want 2", got)
		}
	})

	t.Run("surface-a", func(t *testing.T) {
		up := newFakeUpdater()
		statePath := filepath.Join(t.TempDir(), "interface-ddns-state.json")
		m := NewSurfaceAManagerForTesting(statePath, up, time.Now)
		prov := &config.DDNSProvider{
			Name:            "corp-2136",
			Backend:         "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: "192.0.2.53"},
		}
		catalog := map[string]*config.DDNSProvider{prov.Name: prov}
		scRG1 := SurfaceAScope{
			Key:      ScopeKey{Family: FamilyV4, Interface: "reth1", PolicyID: prov.Name, FQDN: "rg1.example.net", RGOwner: 1},
			Provider: prov,
			FQDN:     "rg1.example.net",
			TTL:      300,
		}
		scRG2 := SurfaceAScope{
			Key:      ScopeKey{Family: FamilyV4, Interface: "reth2", PolicyID: prov.Name, FQDN: "rg2.example.net", RGOwner: 2},
			Provider: prov,
			FQDN:     "rg2.example.net",
			TTL:      300,
		}
		if err := m.Reconcile(context.Background(), []SurfaceAScope{scRG1, scRG2}, fixedObserver("203.0.113.10"), func(ScopeKey) bool { return true }, catalog); err != nil {
			t.Fatalf("Surface A Reconcile publish: %v", err)
		}
		if len(m.state.all()) != 2 {
			t.Fatalf("setup: expected 2 Surface A records, got %d", len(m.state.all()))
		}

		// Demote RG 1 to standby while RG 2 remains owned, and fail RG 2's delete.
		m.SetScopeGate(func(sc ScopeKey) bool { return sc.RGOwner == 2 })
		up.failDel["rg2.example.net"] = true

		if err := m.WithdrawForReset(context.Background(), catalog); err == nil {
			t.Fatal("Surface A WithdrawForReset must fail when owned RG 2 delete fails")
		}
		if got := len(m.state.all()); got != 2 {
			t.Fatalf("aborted Surface A WithdrawForReset prematurely dropped standby row: remaining = %d, want 2", got)
		}
	})
}
