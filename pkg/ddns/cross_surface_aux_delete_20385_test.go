package ddns

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/psaab/xpf/pkg/config"
)

func TestCrossSurfaceCoownTeardownCleansLeasePTRAndDHCID20385(t *testing.T) {
	srv := newFakeDNSServer(t, nil)
	srv.setStateful(true)

	cfg := &config.DHCPDynamicDNSConfig{
		Enabled:         true,
		Domain:          "example.com",
		TTLSeconds:      300,
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: srv.addrUDP},
		ConflictPolicy:  "replace-owned",
	}
	pol := policyFromConfig(cfg)
	var ptrNotAuth, conflict int
	updater := testUpdater(t, srv, cfg, &ptrNotAuth, &conflict)

	m := testDDNS(t, updater)
	// Surface A co-owns the exact same forward A record on the same authority.
	m.SetSurfaceACoownerSource(func() []WireRRClaim {
		return []WireRRClaim{wireRRClaim("host-a.example.com", "A", "10.0.0.10", "")}
	})

	// Phase 1: Lease publishes A + PTR + DHCID on the stateful RFC 2136 server.
	lease := leaseV4("10.0.0.10", "mac:aa:bb:cc:dd:ee:01", "host-a")
	if err := runReconcile(t, m, pol, []Lease{lease}); err != nil {
		t.Fatalf("phase 1 reconcile: %v", err)
	}

	aRR := &dns.A{
		Hdr: dns.RR_Header{Name: "host-a.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   netip.MustParseAddr("10.0.0.10").AsSlice(),
	}
	ptrRR := &dns.PTR{
		Hdr: dns.RR_Header{Name: "10.0.0.10.in-addr.arpa.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300},
		Ptr: "host-a.example.com.",
	}
	dhcidRR, ok := dhcidRRWithDigest("mac:aa:bb:cc:dd:ee:01", "host-a.example.com", 300, false)
	if !ok {
		t.Fatal("failed to construct expected DHCID RR")
	}
	if !srv.zoneHas(aRR) || !srv.zoneHas(ptrRR) || !srv.zoneHas(dhcidRR) {
		t.Fatalf("phase 1 setup incomplete: A=%v PTR=%v DHCID=%v", srv.zoneHas(aRR), srv.zoneHas(ptrRR), srv.zoneHas(dhcidRR))
	}

	// Phase 2: Lease expires while Surface A still co-owns host-a.example.com A.
	// Forward A must survive (no cross-surface clobber!), while lease-only PTR
	// and DHCID MUST be removed so Surface A's eventual forward delete leaves
	// zero orphaned PTR or DHCID records.
	if err := runReconcile(t, m, pol, nil); err != nil {
		t.Fatalf("phase 2 reconcile: %v", err)
	}
	if !srv.zoneHas(aRR) {
		t.Fatal("phase 2 clobbered Surface A's co-owned forward A record")
	}
	if srv.zoneHas(ptrRR) {
		t.Fatal("phase 2 orphaned lease reverse PTR record after cross-surface co-own suppression")
	}
	if srv.zoneHas(dhcidRR) {
		t.Fatal("phase 2 orphaned lease DHCID record after cross-surface co-own suppression")
	}
	if got := m.deleteCoowned.Load(); got != 1 {
		t.Fatalf("deleteCoowned = %d, want 1", got)
	}

	// Phase 3: Surface A later tears down using buildHostRecord (no PTRName, no ClientID).
	hostRec, err := buildHostRecord("host-a.example.com", netip.MustParseAddr("10.0.0.10"), 300)
	if err != nil {
		t.Fatalf("buildHostRecord: %v", err)
	}
	if err := updater.DeleteLease(context.Background(), hostRec); err != nil {
		t.Fatalf("phase 3 Surface A DeleteLease: %v", err)
	}
	if srv.zoneHas(aRR) || srv.zoneHas(ptrRR) || srv.zoneHas(dhcidRR) {
		t.Fatalf("phase 3 left stale records: A=%v PTR=%v DHCID=%v", srv.zoneHas(aRR), srv.zoneHas(ptrRR), srv.zoneHas(dhcidRR))
	}
}

func TestCrossSurfaceCoownNopUpdaterRetainsOwnership20385(t *testing.T) {
	up := newFakeUpdater()
	m := testDDNS(t, up)
	m.SetSurfaceACoownerSource(func() []WireRRClaim {
		return []WireRRClaim{wireRRClaim("host-nop.example.com", "A", "10.0.0.20", "")}
	})

	pol := policyFromConfig(&config.DHCPDynamicDNSConfig{
		Enabled:    true,
		Domain:     "example.com",
		TTLSeconds: 300,
	})
	lease := leaseV4("10.0.0.20", "mac:aa:bb:cc:dd:ee:02", "host-nop")
	if err := runReconcile(t, m, pol, []Lease{lease}); err != nil {
		t.Fatalf("seed reconcile: %v", err)
	}
	if len(m.state.all()) != 1 {
		t.Fatalf("setup: expected 1 owned lease record, got %d", len(m.state.all()))
	}

	// Swap in a nopUpdater (no live backend) while Surface A co-owns the
	// forward A RR. Because the lease still owns auxiliary PTR/DHCID records
	// that Surface A cannot delete, ownership MUST be retained (#2699 / #20385).
	m.mu.Lock()
	owned := m.state.all()[0]
	err := m.deleteOwnedLocked(context.Background(), nopUpdater{}, owned, false)
	remaining := len(m.state.all())
	m.mu.Unlock()
	if !errors.Is(err, errDDNSNoBackendToWithdraw) {
		t.Fatalf("deleteOwnedLocked with nopUpdater under Surface A co-ownership err = %v, want %v", err, errDDNSNoBackendToWithdraw)
	}
	if remaining != 1 {
		t.Fatalf("nopUpdater under Surface A co-ownership dropped ownership: remaining = %d, want 1", remaining)
	}
	if got := m.skippedNoBackend.Load(); got != 1 {
		t.Fatalf("skippedNoBackend = %d, want 1", got)
	}
}

func TestCrossSurfaceAuxDeleteRemovesBothDeviceAndLegacyDHCID20385(t *testing.T) {
	srv := newFakeDNSServer(t, nil)
	srv.setStateful(true)

	cfg := &config.DHCPDynamicDNSConfig{
		Enabled:         true,
		Domain:          "example.com",
		TTLSeconds:      300,
		Backend:         "rfc2136",
		RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: srv.addrUDP},
		ConflictPolicy:  "replace-owned",
	}
	pol := policyFromConfig(cfg)
	var ptrNotAuth, conflict int
	updater := testUpdater(t, srv, cfg, &ptrNotAuth, &conflict)

	m := testDDNS(t, updater)
	m.SetSurfaceACoownerSource(func() []WireRRClaim {
		return []WireRRClaim{wireRRClaim("host-leg.example.com", "A", "10.0.0.30", "")}
	})

	clientID := "mac:aa:bb:cc:dd:ee:03"
	lease := leaseV4("10.0.0.30", clientID, "host-leg")
	if err := runReconcile(t, m, pol, []Lease{lease}); err != nil {
		t.Fatalf("phase 1 reconcile: %v", err)
	}

	deviceDHCID, ok := dhcidRRWithDigest(clientID, "host-leg.example.com", 300, false)
	if !ok {
		t.Fatal("failed to build device DHCID")
	}
	legacyDHCID, ok := legacyDHCIDRR(clientID, "host-leg.example.com.", 300)
	if !ok {
		t.Fatal("expected distinct legacy DHCID for MAC client identity")
	}
	if deviceDHCID.Digest == legacyDHCID.Digest {
		t.Fatal("expected device and legacy DHCID digests to differ")
	}
	// Seed a co-resident legacy DHCID alongside the device DHCID (#16591).
	srv.seedRR(legacyDHCID)
	if !srv.zoneHas(deviceDHCID) || !srv.zoneHas(legacyDHCID) {
		t.Fatalf("setup: expected both device=%v and legacy=%v DHCID in zone", srv.zoneHas(deviceDHCID), srv.zoneHas(legacyDHCID))
	}

	aRR := &dns.A{
		Hdr: dns.RR_Header{Name: "host-leg.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   netip.MustParseAddr("10.0.0.30").AsSlice(),
	}
	ptrRR := &dns.PTR{
		Hdr: dns.RR_Header{Name: "30.0.0.10.in-addr.arpa.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 300},
		Ptr: "host-leg.example.com.",
	}

	// Lease expires while Surface A still co-owns forward A: forward A stays,
	// while PTR, device DHCID, AND legacy DHCID are ALL removed.
	if err := runReconcile(t, m, pol, nil); err != nil {
		t.Fatalf("phase 2 reconcile: %v", err)
	}
	if !srv.zoneHas(aRR) {
		t.Fatal("phase 2 clobbered Surface A's co-owned forward A record")
	}
	if srv.zoneHas(ptrRR) || srv.zoneHas(deviceDHCID) || srv.zoneHas(legacyDHCID) {
		t.Fatalf("phase 2 left orphaned auxiliary records: PTR=%v deviceDHCID=%v legacyDHCID=%v",
			srv.zoneHas(ptrRR), srv.zoneHas(deviceDHCID), srv.zoneHas(legacyDHCID))
	}
}
