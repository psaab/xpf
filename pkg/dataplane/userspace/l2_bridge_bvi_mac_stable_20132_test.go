package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestDefaultBVIMACStableAcrossUnrelatedBridgeDomainEdits20132 pins #20132:
//   - Deleting, inserting, or reordering unrelated bridge domains leaves every
//     surviving domain's default BVI MAC (both BridgeDomainSnapshot.BviMAC and
//     ensured irb.<unit> InterfaceSnapshot.HardwareAddr, plus config SSOT)
//     byte-for-byte unchanged.
//   - Explicit BviMAC remains authoritative.
func TestDefaultBVIMACStableAcrossUnrelatedBridgeDomainEdits20132(t *testing.T) {
	makeCfg := func(bds ...*config.BridgeDomainConfig) *config.Config {
		return &config.Config{
			BridgeDomains: bds,
		}
	}

	bdA := &config.BridgeDomainConfig{Name: "bd-alpha", VlanIDs: []int{10}, RoutingInterface: "irb.10"}
	bdB := &config.BridgeDomainConfig{Name: "bd-beta", VlanIDs: []int{20}, RoutingInterface: "irb.20"}
	bdC := &config.BridgeDomainConfig{Name: "bd-gamma", VlanIDs: []int{30}, RoutingInterface: "irb.30", BviMAC: "02:aa:bb:cc:dd:30"}
	bdNew := &config.BridgeDomainConfig{Name: "bd-000-inserted", VlanIDs: []int{5}, RoutingInterface: "irb.5"}

	baseCfg := makeCfg(bdA, bdB, bdC)
	baseIfaces := ensureIRBInterfaceSnapshots19575(baseCfg, []InterfaceSnapshot{
		{Name: "irb.10"},
		{Name: "irb.20"},
		{Name: "irb.30"},
	})
	baseBDs := buildBridgeDomainSnapshots(baseCfg, baseIfaces)
	wantBetaMAC := baseBDs[1].BviMAC
	if !strings.HasPrefix(wantBetaMAC, "02:bf:bd:") {
		t.Fatalf("derived bd-beta BVI MAC = %q, want 02:bf:bd: prefix", wantBetaMAC)
	}
	if baseIfaces[1].HardwareAddr != wantBetaMAC {
		t.Fatalf("irb.20 HardwareAddr = %q, want %q", baseIfaces[1].HardwareAddr, wantBetaMAC)
	}
	if baseBDs[0].BviMAC == wantBetaMAC {
		t.Fatalf("distinct bridge domains bd-alpha and bd-beta collided on %q", wantBetaMAC)
	}

	// Delete preceding bd-alpha: bd-beta shifts from index 1 -> index 0.
	afterDeleteCfg := makeCfg(bdB, bdC)
	afterDeleteIfaces := ensureIRBInterfaceSnapshots19575(afterDeleteCfg, []InterfaceSnapshot{
		{Name: "irb.20"},
		{Name: "irb.30"},
	})
	afterDeleteBDs := buildBridgeDomainSnapshots(afterDeleteCfg, afterDeleteIfaces)
	if afterDeleteBDs[0].BviMAC != wantBetaMAC {
		t.Fatalf("deleting bd-alpha shifted bd-beta BviMAC from %q to %q", wantBetaMAC, afterDeleteBDs[0].BviMAC)
	}
	if afterDeleteIfaces[0].HardwareAddr != wantBetaMAC {
		t.Fatalf("deleting bd-alpha shifted irb.20 HardwareAddr from %q to %q", wantBetaMAC, afterDeleteIfaces[0].HardwareAddr)
	}
	if afterDeleteBDs[1].BviMAC != "02:aa:bb:cc:dd:30" {
		t.Fatalf("explicit BviMAC = %q, want 02:aa:bb:cc:dd:30", afterDeleteBDs[1].BviMAC)
	}

	// Insert a new domain ahead of bd-beta and reorder: bd-beta MAC stays identical.
	afterInsertCfg := makeCfg(bdNew, bdC, bdB, bdA)
	afterInsertBDs := buildBridgeDomainSnapshots(afterInsertCfg, nil)
	if afterInsertBDs[2].BviMAC != wantBetaMAC {
		t.Fatalf("inserting/reordering domains shifted bd-beta BviMAC from %q to %q", wantBetaMAC, afterInsertBDs[2].BviMAC)
	}
	if gotSSOT := config.BridgeDomainEffectiveBVIMAC(bdB, 99); gotSSOT != wantBetaMAC {
		t.Fatalf("config.BridgeDomainEffectiveBVIMAC(bdB, 99) = %q, want %q", gotSSOT, wantBetaMAC)
	}
}
