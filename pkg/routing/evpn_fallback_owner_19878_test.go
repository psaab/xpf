package routing

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #19878: On a fallback bridge port (DedicatedPort == false), pre-existing
// operator static FDB rows matching a temporarily learned MAC must NOT acquire
// exporter delete authority across aging, HA demotion, or Stop, while a
// locally programmed sibling MAC on the same fallback port MUST be withdrawn.
func TestEVPNFallbackPortNeverAdoptsForeignStaticMACForDeletion19878(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)
	var active atomic.Bool
	active.Store(true)

	foreignMAC := [6]byte{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01}
	siblingMAC := [6]byte{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x02}
	foreignStr := formatMAC19809(foreignMAC)
	siblingStr := formatMAC19809(siblingMAC)

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: foreignStr},
			{BridgeDomain: "bd100", VNI: 10100, MAC: siblingStr},
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
		10100: {
			VNI:           10100,
			BridgeDomain:  "bd100",
			BridgeIfindex: 100,
			VxlanIfindex:  101,
			LocalIfindex:  102,
			LocalPortName: "eth-fallback",
			DedicatedPort: false,
		},
	})
	// Pre-install operator static row with the exact same MAC as foreignMAC.
	backend.fdb[102][foreignMAC] = EVPNLocalFDBEntry{
		LinkIndex: 102,
		MAC:       foreignMAC,
		Flags:     0,
		State:     unix.NUD_NOARP,
	}

	var notifyMu sync.Mutex
	var lastNotified map[uint32]map[string]bool
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool {
		return active.Load()
	}, func(byVNI map[uint32]map[string]bool) {
		notifyMu.Lock()
		lastNotified = byVNI
		notifyMu.Unlock()
	})
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// 1. Learn both foreignMAC and siblingMAC: sibling is programmed & owned;
	//    foreignMAC is NOT programmed/owned, but IS loop-suppressed while wanted.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("learn ExportOnce: %v", err)
	}
	if _, ok := backend.fdb[102][siblingMAC]; !ok {
		t.Fatalf("expected sibling MAC to be programmed on fallback port")
	}
	if snap := exp.ExportedSnapshot()[10100]; len(snap) != 1 || snap[0] != siblingStr {
		t.Fatalf("owned ExportedSnapshot = %v, want only sibling [%s]", snap, siblingStr)
	}
	notifyMu.Lock()
	if !lastNotified[10100][foreignStr] || !lastNotified[10100][siblingStr] {
		t.Fatalf("loop-suppression set missing observed foreign or sibling MAC: %v", lastNotified)
	}
	notifyMu.Unlock()

	// 2. Age both MACs out -> sibling MUST be withdrawn; foreign static MUST survive with 0 deletes.
	src.setRows(nil, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("age ExportOnce: %v", err)
	}
	if _, ok := backend.fdb[102][siblingMAC]; ok {
		t.Fatalf("aged sibling MAC was not withdrawn")
	}
	if _, ok := backend.fdb[102][foreignMAC]; !ok {
		t.Fatalf("aged pass deleted pre-existing foreign static MAC on fallback port")
	}

	// 3. Re-learn both, then demote HA -> sibling withdrawn, foreign static survives.
	src.setRows([]EVPNLocalMAC{
		{BridgeDomain: "bd100", VNI: 10100, MAC: foreignStr},
		{BridgeDomain: "bd100", VNI: 10100, MAC: siblingStr},
	}, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("re-learn ExportOnce: %v", err)
	}
	active.Store(false)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("demote ExportOnce: %v", err)
	}
	if _, ok := backend.fdb[102][siblingMAC]; ok {
		t.Fatalf("demoted sibling MAC was not withdrawn")
	}
	if _, ok := backend.fdb[102][foreignMAC]; !ok {
		t.Fatalf("HA demotion deleted pre-existing foreign static MAC on fallback port")
	}

	// 4. Re-promote, re-learn both, then Stop() -> sibling withdrawn, foreign static survives.
	active.Store(true)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("re-promote ExportOnce: %v", err)
	}
	exp.Stop()
	if _, ok := backend.fdb[102][siblingMAC]; ok {
		t.Fatalf("Stop did not withdraw sibling MAC")
	}
	if _, ok := backend.fdb[102][foreignMAC]; !ok {
		t.Fatalf("Stop deleted pre-existing foreign static MAC on fallback port")
	}
}
