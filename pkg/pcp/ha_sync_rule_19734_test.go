package pcp

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

type ruleRecordingBackend19734 struct {
	mu          sync.Mutex
	pinRules    []string
	renewRules  []string
	nextExtPort uint16
}

func (b *ruleRecordingBackend19734) IsInside(ifID uint16) bool { return ifID == 10 }
func (b *ruleRecordingBackend19734) IsLocal(netip.Addr) bool   { return false }
func (b *ruleRecordingBackend19734) Subscriber(addr netip.Addr, _ uint16) (Subscriber, bool) {
	return Subscriber{
		Rule: "rs-b/r-shared",
		Pool: "shared-pool",
		VRF:  0,
	}, addr == netip.MustParseAddr("100.64.0.10")
}
func (b *ruleRecordingBackend19734) Pin(req PinReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pinRules = append(b.pinRules, req.Rule)
	port := req.PreferPort
	if port == 0 {
		b.nextExtPort++
		port = 40000 + b.nextExtPort
	}
	return PinGrant{
		ExtAddr: netip.MustParseAddr("198.51.100.10"),
		ExtPort: port,
		Pool:    req.Pool,
		Created: true,
		Token:   [2]uint32{1, 1},
	}, PinOK
}
func (b *ruleRecordingBackend19734) Renew(req PinRenewReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.renewRules = append(b.renewRules, req.Rule)
	return req.Grant, PinOK
}
func (b *ruleRecordingBackend19734) Unpin(PinGrant)                                    {}
func (b *ruleRecordingBackend19734) Filter(uint8, netip.AddrPort, netip.AddrPort) bool { return true }
func (b *ruleRecordingBackend19734) Log(LeaseEvent)                                    {}

func TestSyncLeasePreservesOriginatingRuleOnExportImportAndRenew19734(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 23, 0, 0, 0, time.UTC)
	sub := netip.MustParseAddr("100.64.0.10")

	primaryBE := &ruleRecordingBackend19734{}
	primary := New(DefaultConfig(), primaryBE, t0)
	var hooked SyncEvent
	primary.SetSyncHook(func(ev SyncEvent) { hooked = ev })

	req := &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        Nonce{1, 2, 3, 4},
		Protocol:     17,
		InternalPort: 5060,
	}
	respBytes := primary.Handle(t0, EncodeRequest(req), netip.AddrPortFrom(sub, 55000), 10)
	resp, _, err := DecodeResponse(respBytes)
	if err != nil || resp.Result != ResultSuccess {
		t.Fatalf("primary MAP failed: resp=%+v err=%v", resp, err)
	}
	if hooked.Lease.Rule != "rs-b/r-shared" {
		t.Fatalf("SyncHook lease Rule = %q, want %q", hooked.Lease.Rule, "rs-b/r-shared")
	}

	exported := primary.ExportSyncLeases(t0)
	if len(exported) != 1 || exported[0].Rule != "rs-b/r-shared" {
		t.Fatalf("ExportSyncLeases = %+v, want 1 lease with Rule=rs-b/r-shared", exported)
	}

	standbyBE := &ruleRecordingBackend19734{}
	standby := New(DefaultConfig(), standbyBE, t0)
	if ok := standby.ImportSyncLease(t0.Add(time.Second), exported[0]); !ok {
		t.Fatal("standby ImportSyncLease (create) returned false")
	}
	if len(standbyBE.pinRules) != 1 || standbyBE.pinRules[0] != "rs-b/r-shared" {
		t.Fatalf("standby Pin rules = %v, want [rs-b/r-shared]", standbyBE.pinRules)
	}

	// Renew import with empty rec.Rule must fall back to the persisted existing.rule.
	renewRec := exported[0]
	renewRec.Rule = ""
	renewRec.RemainingSec = 600
	if ok := standby.ImportSyncLease(t0.Add(2*time.Second), renewRec); !ok {
		t.Fatal("standby ImportSyncLease (renew fallback) returned false")
	}
	if len(standbyBE.renewRules) != 1 || standbyBE.renewRules[0] != "rs-b/r-shared" {
		t.Fatalf("standby Renew rules = %v, want [rs-b/r-shared]", standbyBE.renewRules)
	}
	reExported := standby.ExportSyncLeases(t0.Add(2 * time.Second))
	if len(reExported) != 1 || reExported[0].Rule != "rs-b/r-shared" {
		t.Fatalf("standby re-exported Rule = %+v, want rs-b/r-shared", reExported)
	}
}
