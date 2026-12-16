package pcp

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

type syncDeleteBackend20010 struct {
	mu          sync.Mutex
	pins        []PinReq
	renews      []PinRenewReq
	unpins      []PinGrant
	nextExtPort uint16
}

func (b *syncDeleteBackend20010) IsInside(ifID uint16) bool { return ifID == 10 }
func (b *syncDeleteBackend20010) IsLocal(netip.Addr) bool   { return false }
func (b *syncDeleteBackend20010) Subscriber(addr netip.Addr, _ uint16) (Subscriber, bool) {
	return Subscriber{Rule: "rs1/r1", Pool: "cgnat", VRF: 0}, true
}
func (b *syncDeleteBackend20010) Pin(req PinReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pins = append(b.pins, req)
	port := req.PreferPort
	if port == 0 {
		b.nextExtPort++
		port = 41000 + b.nextExtPort
	}
	ext := req.ExtAddr
	if !ext.IsValid() {
		ext = netip.MustParseAddr("198.51.100.10")
	}
	return PinGrant{
		ExtAddr: ext,
		ExtPort: port,
		Pool:    req.Pool,
		Created: true,
		Token:   [2]uint32{uint32(port), 1},
	}, PinOK
}
func (b *syncDeleteBackend20010) Renew(req PinRenewReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.renews = append(b.renews, req)
	return req.Grant, PinOK
}
func (b *syncDeleteBackend20010) Unpin(g PinGrant) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unpins = append(b.unpins, g)
}
func (b *syncDeleteBackend20010) Filter(uint8, netip.AddrPort, netip.AddrPort) bool { return true }
func (b *syncDeleteBackend20010) Log(LeaseEvent)                                    {}

func TestImportSyncLeaseShortensLifetimeAndReplacesExternalTuple20010(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	be := &syncDeleteBackend20010{}
	standby := New(DefaultConfig(), be, t0)

	hookCalls := 0
	standby.SetSyncHook(func(SyncEvent) { hookCalls++ })

	rec := SyncLease{
		Opcode:       OpMap,
		Proto:        17,
		VRF:          0,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        Nonce{1, 2, 3, 4},
		Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
		External:     netip.MustParseAddrPort("198.51.100.10:41001"),
		Client:       netip.MustParseAddr("100.64.0.10"),
		RemainingSec: 600,
		Epoch:        120,
	}
	if !standby.ImportSyncLease(t0, rec) {
		t.Fatal("initial ImportSyncLease returned false")
	}
	if got := standby.Epoch(t0); got != 120 {
		t.Fatalf("Epoch after initial import = %d, want 120", got)
	}

	// Authoritative HA refresh with SHORTER remaining lifetime must shorten expiry.
	shorter := rec
	shorter.RemainingSec = 180
	shorter.Epoch = 125
	if !standby.ImportSyncLease(t0.Add(5*time.Second), shorter) {
		t.Fatal("shorter-lifetime ImportSyncLease returned false")
	}
	leases := standby.LeasesAt(t0.Add(5 * time.Second))
	if len(leases) != 1 {
		t.Fatalf("len(leases) = %d, want 1", len(leases))
	}
	wantExp := t0.Add(185 * time.Second)
	if !leases[0].Expires.Equal(wantExp) {
		t.Fatalf("shortened expiry = %v, want %v", leases[0].Expires, wantExp)
	}

	// Reassigned external tuple on primary must unpin the obsolete pin and install the new one.
	reassigned := shorter
	reassigned.External = netip.MustParseAddrPort("198.51.100.10:42002")
	reassigned.RemainingSec = 300
	reassigned.Epoch = 130
	if !standby.ImportSyncLease(t0.Add(10*time.Second), reassigned) {
		t.Fatal("reassigned-external ImportSyncLease returned false")
	}
	leases = standby.LeasesAt(t0.Add(10 * time.Second))
	if len(leases) != 1 || leases[0].External != reassigned.External {
		t.Fatalf("leases after external tuple reassignment = %+v, want external %v", leases, reassigned.External)
	}
	if len(be.unpins) != 1 || be.unpins[0].ExtPort != 41001 {
		t.Fatalf("expected obsolete external port 41001 to be unpinned, got %+v", be.unpins)
	}
	if hookCalls != 0 {
		t.Fatalf("ImportSyncLease invoked syncHook %d times, want 0 (no echo loop)", hookCalls)
	}
}

func TestDeleteSyncLeaseAndPruneSyncLeasesNoEchoLoop20010(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	be := &syncDeleteBackend20010{}
	standby := New(DefaultConfig(), be, t0)

	hookCalls := 0
	standby.SetSyncHook(func(SyncEvent) { hookCalls++ })

	mapRec := SyncLease{
		Opcode:       OpMap,
		Proto:        17,
		VRF:          0,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        Nonce{1, 1, 1, 1},
		Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
		External:     netip.MustParseAddrPort("198.51.100.10:41001"),
		Client:       netip.MustParseAddr("100.64.0.10"),
		RemainingSec: 300,
		Epoch:        50,
	}
	peerRec := SyncLease{
		Opcode:       OpPeer,
		Proto:        6,
		VRF:          0,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        Nonce{2, 2, 2, 2},
		Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
		External:     netip.MustParseAddrPort("198.51.100.10:41002"),
		Remote:       netip.MustParseAddrPort("203.0.113.50:443"),
		Client:       netip.MustParseAddr("100.64.0.10"),
		RemainingSec: 300,
		Epoch:        55,
	}
	keepRec := SyncLease{
		Opcode:       OpMap,
		Proto:        6,
		VRF:          0,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        Nonce{3, 3, 3, 3},
		Internal:     netip.MustParseAddrPort("100.64.0.11:8080"),
		External:     netip.MustParseAddrPort("198.51.100.10:41003"),
		Client:       netip.MustParseAddr("100.64.0.11"),
		RemainingSec: 300,
		Epoch:        60,
	}

	for _, rec := range []SyncLease{mapRec, peerRec, keepRec} {
		if !standby.ImportSyncLease(t0, rec) {
			t.Fatalf("ImportSyncLease(%+v) returned false", rec)
		}
	}

	// Delete PEER lease explicitly and verify MAP lease on same internal socket stays intact.
	delPeer := peerRec
	delPeer.Epoch = 90
	if !standby.DeleteSyncLease(t0.Add(2*time.Second), delPeer) {
		t.Fatal("DeleteSyncLease(PEER) returned false")
	}
	if got := standby.Epoch(t0.Add(2 * time.Second)); got != 90 {
		t.Fatalf("Epoch after DeleteSyncLease = %d, want 90", got)
	}
	if len(standby.LeasesAt(t0.Add(2*time.Second))) != 2 {
		t.Fatalf("expected 2 remaining leases after PEER delete, got %d", len(standby.LeasesAt(t0.Add(2*time.Second))))
	}
	if standby.DeleteSyncLease(t0.Add(2*time.Second), delPeer) {
		t.Fatal("duplicate DeleteSyncLease must return false")
	}

	// Prune snapshot containing only keepRec must unpin and remove mapRec.
	pruned := standby.PruneSyncLeases(t0.Add(3*time.Second), []SyncLease{keepRec})
	if pruned != 1 {
		t.Fatalf("PruneSyncLeases removed %d leases, want 1", pruned)
	}
	rem := standby.LeasesAt(t0.Add(3 * time.Second))
	if len(rem) != 1 || rem[0].Internal != keepRec.Internal {
		t.Fatalf("remaining leases after prune = %+v, want only %v", rem, keepRec.Internal)
	}
	if len(be.unpins) != 2 {
		t.Fatalf("backend Unpin calls = %d, want 2 (1 delete + 1 prune)", len(be.unpins))
	}
	if hookCalls != 0 {
		t.Fatalf("DeleteSyncLease/PruneSyncLeases invoked syncHook %d times, want 0", hookCalls)
	}
}
