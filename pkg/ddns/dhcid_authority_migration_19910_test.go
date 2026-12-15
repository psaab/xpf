package ddns

import (
	"context"
	"testing"

	"github.com/miekg/dns"
	"github.com/psaab/xpf/pkg/config"
)

func TestServerMigrationRemovesOldDHCID19910(t *testing.T) {
	srvA := newFakeDNSServer(t, nil)
	srvA.setStateful(true)
	srvB := newFakeDNSServer(t, nil)
	srvB.setStateful(true)

	m, src := prodManagerTo(t, srvA)
	// Override prodManagerTo's fixed-server factory so each Reconcile dials
	// the UpdateServer named in cfg (srvA on pass 1, srvB on pass 2).
	m.newUpdater = func(pol ddnsPolicy, c *config.DHCPDynamicDNSConfig) (DNSUpdater, error) {
		if pol.backend != "rfc2136" || c == nil || c.UpdateServer == "" {
			return nopUpdater{}, nil
		}
		return newRFC2136Updater(pol, c.RFC2136Endpoint, nil,
			func() { m.skippedPTRNotAuth.Add(1) },
			func() { m.skippedConflict.Add(1) })
	}
	fqdn := dns.Fqdn("laptop.example.com")
	src.v4 = []Lease{{
		Family:   4,
		Address:  "10.0.1.5",
		Identity: "cid:01aabbccddeeff",
		SubnetID: "1",
		HostName: "laptop",
	}}

	cfgA := ddnsCfg(srvA.addrUDP)
	cfgA.DynamicDNS.ConflictPolicy = "replace-owned"
	if err := m.Reconcile(context.Background(), cfgA); err != nil {
		t.Fatalf("publish on srvA: %v", err)
	}
	if !zoneHasType(srvA, fqdn, dns.TypeA) || !zoneHasType(srvA, fqdn, dns.TypeDHCID) {
		t.Fatalf("expected A and DHCID on srvA after initial publish")
	}

	// Migrate the unchanged lease to independent RFC 2136 server B.
	cfgB := ddnsCfg(srvB.addrUDP)
	cfgB.DynamicDNS.ConflictPolicy = "replace-owned"
	if err := m.Reconcile(context.Background(), cfgB); err != nil {
		t.Fatalf("migrate srvA -> srvB: %v", err)
	}

	if zoneHasType(srvA, fqdn, dns.TypeA) {
		t.Fatalf("#19910: old server A still has A record after migration")
	}
	if zoneHasType(srvA, fqdn, dns.TypeDHCID) {
		t.Fatalf("#19910: old server A still has orphaned DHCID after migration to independent server B")
	}
	if !zoneHasType(srvB, fqdn, dns.TypeA) || !zoneHasType(srvB, fqdn, dns.TypeDHCID) {
		t.Fatalf("expected A and DHCID published on new server B after migration")
	}
}

func TestSameAuthorityIPMoveAndDualStackRetainDHCID19910(t *testing.T) {
	t.Run("SameAuthorityIPMoveKeepsDHCIDAcrossCoexistingTXT", func(t *testing.T) {
		srv := newFakeDNSServer(t, nil)
		srv.setStateful(true)
		m, src := prodManagerTo(t, srv)
		fqdn := dns.Fqdn("laptop.example.com")

		cfg := ddnsCfg(srv.addrUDP)
		cfg.DynamicDNS.ConflictPolicy = "replace-owned"
		src.v4 = []Lease{{
			Family:   4,
			Address:  "10.0.1.5",
			Identity: "cid:01aabbccddeeff",
			SubnetID: "1",
			HostName: "laptop",
		}}
		if err := m.Reconcile(context.Background(), cfg); err != nil {
			t.Fatalf("initial publish: %v", err)
		}
		// Seed a coexisting TXT RR at the name so Pass 2 relies on the kept
		// DHCID proof under RFC 4703 Attempt B.
		txt, err := dns.NewRR(fqdn + " 300 IN TXT \"coexisting\"")
		if err != nil {
			t.Fatalf("NewRR TXT: %v", err)
		}
		srv.seedRR(txt)

		// Move IP on the SAME authority.
		src.v4 = []Lease{{
			Family:   4,
			Address:  "10.0.1.6",
			Identity: "cid:01aabbccddeeff",
			SubnetID: "1",
			HostName: "laptop",
		}}
		if err := m.Reconcile(context.Background(), cfg); err != nil {
			t.Fatalf("same-authority IP move failed (DHCID was not retained): %v", err)
		}
		if !zoneHasType(srv, fqdn, dns.TypeA) || !zoneHasType(srv, fqdn, dns.TypeDHCID) {
			t.Fatalf("expected new A and retained DHCID on same authority after IP move")
		}
	})

	t.Run("CredentialRotationOnSameAuthorityKeepsDHCID", func(t *testing.T) {
		updOld := newFakeUpdater()
		updNew := newFakeUpdater()
		m := testDDNS(t, nopUpdater{})
		cfgOld := &config.DHCPDynamicDNSConfig{
			Enabled:        true,
			Domain:         "lan.example.net",
			ConflictPolicy: "replace-owned",
			Backend:        "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{
				UpdateServer:  "ns1.example.net:53",
				TSIGKeyName:   "key-old",
				TSIGAlgorithm: "hmac-sha256",
			},
		}
		cfgNew := &config.DHCPDynamicDNSConfig{
			Enabled:        true,
			Domain:         "lan.example.net",
			ConflictPolicy: "replace-owned",
			Backend:        "rfc2136",
			RFC2136Endpoint: config.RFC2136Endpoint{
				UpdateServer:  "ns1.example.net:53",
				TSIGKeyName:   "key-new",
				TSIGAlgorithm: "hmac-sha256",
			},
		}
		polOld := policyFromConfig(cfgOld)
		polNew := policyFromConfig(cfgNew)
		fpOld := dhcpBackendFingerprint(polOld, cfgOld)
		fpNew := dhcpBackendFingerprint(polNew, cfgNew)
		lease := leaseV4("10.0.1.5", "cid:01aabbccddeeff", "laptop")

		driveReconcile(t, m, &reconcileEnv{
			pol:       [2]ddnsPolicy{polOld, polOld},
			updater:   [2]DNSUpdater{updOld, updOld},
			backendFP: [2]string{fpOld, fpOld},
		}, []Lease{lease})

		driveReconcile(t, m, &reconcileEnv{
			pol:         [2]ddnsPolicy{polNew, polNew},
			updater:     [2]DNSUpdater{updNew, updNew},
			backendFP:   [2]string{fpNew, fpNew},
			prevUpdater: [2]DNSUpdater{updOld, updOld},
			prevFP:      [2]string{fpOld, fpOld},
		}, []Lease{lease})

		updOld.mu.Lock()
		dels := append([]LeaseDNSRecord(nil), updOld.deletes...)
		updOld.mu.Unlock()
		if len(dels) != 1 {
			t.Fatalf("expected 1 delete on old credential updater, got %d", len(dels))
		}
		if !dels[0].KeepForwardDHCID {
			t.Fatalf("#19910: credential rotation on same authority cleared KeepForwardDHCID")
		}
	})

	t.Run("DualStackSameAuthorityRetainsDHCIDWhenOneFamilyExpires", func(t *testing.T) {
		srv := newFakeDNSServer(t, nil)
		srv.setStateful(true)
		m, src := prodManagerTo(t, srv)
		fqdn := dns.Fqdn("laptop.example.com")

		cfg := ddnsCfg(srv.addrUDP)
		cfg.DynamicDNS.ConflictPolicy = "replace-owned"
		cfg.DynamicDNSv6 = cfg.DynamicDNS

		src.v4 = []Lease{{Family: 4, Address: "10.0.1.5", Identity: "mac:aa:bb:cc:dd:ee:01", SubnetID: "1", HostName: "laptop"}}
		src.v6 = []Lease{{Family: 6, Address: "2001:db8::5", Identity: "mac:aa:bb:cc:dd:ee:01", SubnetID: "1", HostName: "laptop"}}
		if err := m.Reconcile(context.Background(), cfg); err != nil {
			t.Fatalf("dual-stack publish: %v", err)
		}

		// Expire v4 while v6 stays alive on the same authority.
		src.v4 = nil
		if err := m.Reconcile(context.Background(), cfg); err != nil {
			t.Fatalf("v4 expiry: %v", err)
		}
		if zoneHasType(srv, fqdn, dns.TypeA) {
			t.Fatalf("expired A record should be removed")
		}
		if !zoneHasType(srv, fqdn, dns.TypeAAAA) || !zoneHasType(srv, fqdn, dns.TypeDHCID) {
			t.Fatalf("surviving same-authority AAAA must retain DHCID")
		}
	})
}
