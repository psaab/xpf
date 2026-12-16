package daemon

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ddns"
)

type spyResetUpdater20147 struct {
	mu      sync.Mutex
	deletes []string
}

func (s *spyResetUpdater20147) UpsertLease(context.Context, ddns.LeaseDNSRecord) error {
	return nil
}

func (s *spyResetUpdater20147) DeleteLease(_ context.Context, rec ddns.LeaseDNSRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, rec.FQDN)
	return nil
}

func (s *spyResetUpdater20147) deletedFQDNs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.deletes...)
}

func TestDaemonResetScopeGateSurfaceBVsSurfaceARG0Semantics20147(t *testing.T) {
	// Node 1 is standby for RG 0 (control plane) and RG 1, and master for RG 2.
	node1 := &Daemon{
		rgStates: make(map[int]*rgStateMachine),
		cluster:  cluster.NewManager(1, 0),
	}
	node1.getOrCreateRGState(0).SetCluster(false)
	node1.getOrCreateRGState(1).SetCluster(false)
	node1.getOrCreateRGState(2).SetCluster(true)

	surfAGate := node1.surfaceAResetScopeGate()
	surfBGate := node1.ddnsResetScopeGate()

	// RGOwner == 0: Surface A gates to the RG0 primary (false on node 1),
	// whereas Surface B admits non-RETH local pools unconditionally (true).
	if surfAGate(ddns.ScopeKey{RGOwner: 0}) {
		t.Fatal("Surface A reset gate must reject RGOwner==0 on RG0 standby node")
	}
	if !surfBGate(ddns.ScopeKey{RGOwner: 0}) {
		t.Fatal("Surface B reset gate must admit RGOwner==0 local pools even on RG0 standby node")
	}

	// RG 1 (peer-mastered): both surfaces gate closed.
	if surfAGate(ddns.ScopeKey{RGOwner: 1}) || surfBGate(ddns.ScopeKey{RGOwner: 1}) {
		t.Fatal("peer-mastered RG 1 must be gated closed on both surfaces")
	}

	// RG 2 (locally mastered): both surfaces admit.
	if !surfAGate(ddns.ScopeKey{RGOwner: 2}) || !surfBGate(ddns.ScopeKey{RGOwner: 2}) {
		t.Fatal("locally mastered RG 2 must be admitted on both surfaces")
	}
}

func TestDaemonWithdrawDDNSForResetStandbyPostBootBeforeReconcile20147(t *testing.T) {
	isolateFactoryResetOwnershipPaths(t)

	var surfAMu sync.Mutex
	var surfADeleted []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("offline") == "YES" {
			surfAMu.Lock()
			surfADeleted = append(surfADeleted, r.URL.Query().Get("hostname"))
			surfAMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("good 203.0.113.10\n"))
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	store := testStoreWithSetConfig(t, []string{
		"set system services dynamic-dns provider dyn1 backend dyndns2",
		fmt.Sprintf("set system services dynamic-dns provider dyn1 server %s/nic/update", srv.URL),
		"set system services dynamic-dns provider dyn1 username ops",
		"set system services dynamic-dns provider dyn1 password test-pass-20147",
		"set system services dhcp-local-server dynamic-dns enable",
		"set system services dhcp-local-server dynamic-dns domain example.com",
		"set system services dhcp-local-server dynamic-dns backend rfc2136",
		"set system services dhcp-local-server dynamic-dns update-server 192.0.2.53",
	})
	cfg := store.ActiveConfig()
	prov := cfg.System.Services.DynamicDNS.Providers["dyn1"]
	catalog := map[string]*config.DDNSProvider{prov.Name: prov}

	// Seed persisted Surface A ownership on disk for RG 1 (will become standby)
	// and RG 2 (locally mastered), using the production dyndns2 backend.
	seedSurfA := ddns.NewSurfaceAManagerForTesting(resetDDNSSurfaceAPath, nil, time.Now)
	seedSurfA.SetCheckIPRootCAsForTesting(roots)
	scA1 := ddns.SurfaceAScope{
		Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "reth1", PolicyID: prov.Name, FQDN: "reth1.example.net", RGOwner: 1},
		Provider: prov,
		FQDN:     "reth1.example.net",
		TTL:      300,
	}
	scA2 := ddns.SurfaceAScope{
		Key:      ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "reth2", PolicyID: prov.Name, FQDN: "reth2.example.net", RGOwner: 2},
		Provider: prov,
		FQDN:     "reth2.example.net",
		TTL:      300,
	}
	obs := func(context.Context, ddns.SurfaceAScope) (ddns.AddressObservation, bool) {
		return ddns.AddressObservation{Addr: netip.MustParseAddr("203.0.113.10")}, true
	}
	if err := seedSurfA.Reconcile(context.Background(), []ddns.SurfaceAScope{scA1, scA2}, obs, func(ddns.ScopeKey) bool { return true }, catalog); err != nil {
		t.Fatalf("seed Surface A ownership: %v", err)
	}

	// Seed persisted Surface B ownership on disk for RG 1 (peer-mastered) and
	// RGOwner == 0 (local non-RETH pool that must still withdraw on RG0 standby).
	seedSurfB := ddns.NewManagerForTesting(
		func(_ string, family int, _ time.Time) ([]ddns.Lease, error) {
			if family == 4 {
				return []ddns.Lease{
					{Family: 4, Address: "10.0.1.50", Identity: "mac:aa:bb:cc:dd:ee:01", HostName: "peer-rg1"},
					{Family: 4, Address: "10.0.0.50", Identity: "mac:aa:bb:cc:dd:ee:02", HostName: "local-rg0"},
				}, nil
			}
			return nil, nil
		},
		nil,
		resetDDNSLeaseStatePath,
		"fake4",
		"",
		"node1",
		time.Now,
		func(*config.DHCPDynamicDNSConfig) (ddns.DNSUpdater, error) { return &spyResetUpdater20147{}, nil },
	)
	if err := seedSurfB.ReconcileScoped(context.Background(), &cfg.System.DHCPServer, ddns.ReconcileOptions{
		Gate: func(ddns.ScopeKey) bool { return true },
		Resolver: func(l ddns.Lease) (ddns.ScopeKey, bool) {
			if l.Address == "10.0.1.50" {
				return ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "reth1", RGOwner: 1}, true
			}
			return ddns.ScopeKey{Family: ddns.FamilyV4, Interface: "ge-0/0/1", RGOwner: 0}, true
		},
	}); err != nil {
		t.Fatalf("seed Surface B ownership: %v", err)
	}

	// Construct a fresh post-boot HA standby daemon (node 1: RG 0 standby, RG 1
	// standby, RG 2 master) whose DDNS managers have NEVER run a reconcile pass
	// or had SetScopeGate called yet — Daemon.withdrawDDNSForReset MUST wire
	// both live gates before calling WithdrawForReset.
	spySurfB := &spyResetUpdater20147{}
	d := &Daemon{
		store:    store,
		rgStates: make(map[int]*rgStateMachine),
		cluster:  cluster.NewManager(1, 0),
		ddns: ddns.NewManagerForTesting(
			nil,
			nil,
			resetDDNSLeaseStatePath,
			"fake4",
			"",
			"node1",
			time.Now,
			func(*config.DHCPDynamicDNSConfig) (ddns.DNSUpdater, error) { return spySurfB, nil },
		),
	}
	surfAMgr := ddns.NewSurfaceAManagerForTesting(resetDDNSSurfaceAPath, nil, time.Now)
	surfAMgr.SetCheckIPRootCAsForTesting(roots)
	d.surfaceA.mgr = surfAMgr
	d.getOrCreateRGState(0).SetCluster(false)
	d.getOrCreateRGState(1).SetCluster(false)
	d.getOrCreateRGState(2).SetCluster(true)

	if err := d.withdrawDDNSForReset(); err != nil {
		t.Fatalf("withdrawDDNSForReset on standby HA daemon: %v", err)
	}

	// Surface A: only locally mastered RG 2 (reth2.example.net) withdrawn; peer RG 1 preserved.
	surfAMu.Lock()
	gotA := append([]string(nil), surfADeleted...)
	surfAMu.Unlock()
	if len(gotA) != 1 || gotA[0] != "reth2.example.net" {
		t.Fatalf("Surface A deleted FQDNs = %v, want [reth2.example.net]", gotA)
	}
	// Surface B: local RGOwner==0 pool (local-rg0.example.com) withdrawn even on RG0 standby;
	// peer-mastered RG 1 (peer-rg1.example.com) preserved.
	gotB := spySurfB.deletedFQDNs()
	if len(gotB) != 1 || gotB[0] != "local-rg0.example.com" {
		t.Fatalf("Surface B deleted FQDNs = %v, want [local-rg0.example.com]", gotB)
	}
	if err := ddns.CheckStateEmpty(resetDDNSLeaseStatePath); err != nil {
		t.Fatalf("Surface B state not empty after reset: %v", err)
	}
	if err := ddns.CheckStateEmpty(resetDDNSSurfaceAPath); err != nil {
		t.Fatalf("Surface A state not empty after reset: %v", err)
	}
}
