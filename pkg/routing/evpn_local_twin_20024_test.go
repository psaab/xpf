package routing

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/vishvananda/netlink"
)

// TestEVPNLocalExportMissingTargetReturnsError20024 ensures that when an active
// EVPN domain resolves no export target, ExportOnce surfaces an explicit error
// instead of silently continuing and returning nil (#20024).
func TestEVPNLocalExportMissingTargetReturnsError20024(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)
	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(nil)
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, nil, nil)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	err := exp.ExportOnce(context.Background())
	if err == nil {
		t.Fatalf("expected non-nil error when active EVPN domain resolves no target, got nil")
	}
	if !strings.Contains(err.Error(), "10100") {
		t.Fatalf("expected missing target error to name VNI 10100, got %v", err)
	}
}

// TestEVPNLocalExportAutoReconcilesTwinNetns20024 runs in an empty isolated
// network namespace with zero pre-created bridge/VXLAN/dummy links and proves
// that NetlinkEVPNLocalFDBBackend declaratively creates br<vni>+vx<vni>+bdl<vni>,
// programs local static FDB entries, and adopts partial operator twins (#20024).
func TestEVPNLocalExportAutoReconcilesTwinNetns20024(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("create private netns (run under testguard-run.sh or unshare -rn): %v", err)
	}
	evpnLocalTwinNetnsChild20024(t)
}

func evpnLocalTwinNetnsChild20024(t *testing.T) {
	// Start from a completely empty netns (no br10100, vx10100, or bdl10100).
	if _, err := netlink.LinkByName("vx10100"); err == nil {
		t.Fatalf("precondition failed: vx10100 already exists in fresh netns")
	}

	cfg := testEVPNExportConfig19809(10100, 0)
	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:99", Interface: "ge-0/0/1.0"},
		},
	}
	exp := NewEVPNLocalMACExporter(src, NetlinkEVPNLocalFDBBackend{}, time.Hour, nil, nil)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// First pass must declaratively create br10100, vx10100, bdl10100 and export the MAC.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("ExportOnce on empty netns failed: %v", err)
	}

	brLink, err := netlink.LinkByName("br10100")
	if err != nil {
		t.Fatalf("expected br10100 to be created: %v", err)
	}
	if _, ok := brLink.(*netlink.Bridge); !ok {
		t.Fatalf("br10100 type = %T, want *netlink.Bridge", brLink)
	}
	vxLink, err := netlink.LinkByName("vx10100")
	if err != nil {
		t.Fatalf("expected vx10100 to be created: %v", err)
	}
	vx, ok := vxLink.(*netlink.Vxlan)
	if !ok || vx.VxlanId != 10100 || vx.Attrs().MasterIndex != brLink.Attrs().Index {
		t.Fatalf("unexpected vx10100 state: type=%T vni=%d master=%d want_master=%d",
			vxLink, vx.VxlanId, vx.Attrs().MasterIndex, brLink.Attrs().Index)
	}
	if !vx.SrcAddr.Equal(net.ParseIP("10.255.0.1")) {
		t.Fatalf("vx10100 SrcAddr = %v, want 10.255.0.1", vx.SrcAddr)
	}
	locLink, err := netlink.LinkByName("bdl10100")
	if err != nil {
		t.Fatalf("expected bdl10100 to be created: %v", err)
	}
	if locLink.Attrs().MasterIndex != brLink.Attrs().Index {
		t.Fatalf("bdl10100 master = %d, want %d", locLink.Attrs().MasterIndex, brLink.Attrs().Index)
	}

	fdbRows, err := NetlinkEVPNLocalFDBBackend{}.ListBridgeFDB(context.Background())
	if err != nil {
		t.Fatalf("ListBridgeFDB: %v", err)
	}
	wantMAC, _ := parseUnicastMAC19809("02:aa:bb:cc:dd:99")
	found := false
	for _, row := range fdbRows {
		if row.LinkIndex == locLink.Attrs().Index && row.MAC == wantMAC && IsExportedLocalFDBEntry(row.Flags, row.State, len(row.MAC)) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected exported local MAC 02:aa:bb:cc:dd:99 on bdl10100, got %+v", fdbRows)
	}

	// Second pass must be idempotent against the existing reconciled twin.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("second ExportOnce failed: %v", err)
	}

	// Partial operator-provisioned twin (bridge + vxlan, missing local dummy port):
	// ResolveTargets must adopt the existing bridge/vxlan and create only bdl20200.
	opBr := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "opbr202"}}
	if err := netlink.LinkAdd(opBr); err != nil {
		t.Fatalf("add opbr202: %v", err)
	}
	opBrLink, err := netlink.LinkByName("opbr202")
	if err != nil {
		t.Fatalf("lookup opbr202: %v", err)
	}
	opVx := &netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: "opvx202"},
		VxlanId:   20200,
		SrcAddr:   net.ParseIP("10.255.0.1"),
		Port:      4789,
		Learning:  false,
	}
	if err := netlink.LinkAdd(opVx); err != nil {
		t.Fatalf("add opvx202: %v", err)
	}
	opVxLink, err := netlink.LinkByName("opvx202")
	if err != nil {
		t.Fatalf("lookup opvx202: %v", err)
	}
	if err := netlink.LinkSetMaster(opVxLink, opBrLink); err != nil {
		t.Fatalf("enslave opvx202: %v", err)
	}
	targets, err := NetlinkEVPNLocalFDBBackend{}.ResolveTargets(context.Background(), []EVPNLocalExportDomain{
		{BridgeDomain: "bd202", VNI: 20200},
	})
	if err != nil {
		t.Fatalf("ResolveTargets for partial operator twin: %v", err)
	}
	gotTarget, ok := targets[20200]
	if !ok || gotTarget.BridgeIfindex != opBrLink.Attrs().Index || gotTarget.VxlanIfindex != opVxLink.Attrs().Index || !gotTarget.DedicatedPort {
		t.Fatalf("unexpected adopted partial target: %+v ok=%v", gotTarget, ok)
	}
	if _, err := netlink.LinkByName("vx20200"); err == nil {
		t.Fatalf("ResolveTargets created duplicate vx20200 despite existing opvx202")
	}
}
