package routing

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEVPNLocalExportStandbyCrashOrphanSweep20421 verifies that a fresh
// exporter starting in HA standby sweeps exporter-shaped static FDB rows left
// on dedicated twin ports by a crashed predecessor, preserves foreign static
// rows on fallback ports, retries failed withdrawals, and performs zero
// steady-state kernel calls afterward (#20421).
func TestEVPNLocalExportStandbyCrashOrphanSweep20421(t *testing.T) {
	t.Run("dedicated_port_sweeps_orphans_and_retries_on_error", func(t *testing.T) {
		cfg := testEVPNExportConfig19809(10100, 1)
		src := &fakeEVPNLocalMACSource19809{
			rows: []EVPNLocalMAC{
				{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RedundancyGroup: 1},
			},
		}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {
				VNI:           10100,
				BridgeDomain:  "bd100",
				BridgeIfindex: 100,
				VxlanIfindex:  101,
				LocalIfindex:  102,
				LocalPortName: "bdl10100",
				DedicatedPort: true,
			},
		})
		orphan1, _ := parseUnicastMAC19809("02:aa:bb:cc:dd:01")
		orphan2, _ := parseUnicastMAC19809("02:aa:bb:cc:dd:02")
		permMAC, _ := parseUnicastMAC19809("02:aa:bb:cc:dd:fe")
		backend.fdb[102] = map[[6]byte]EVPNLocalFDBEntry{
			orphan1: {LinkIndex: 102, MAC: orphan1, State: unix.NUD_NOARP, Flags: unix.NTF_MASTER},
			orphan2: {LinkIndex: 102, MAC: orphan2, State: unix.NUD_NOARP, Flags: unix.NTF_MASTER},
			permMAC: {LinkIndex: 102, MAC: permMAC, State: unix.NUD_PERMANENT, Flags: unix.NTF_MASTER},
		}
		// Inject one transient withdrawal failure first; must retry next pass.
		backend.withdrawErr = errors.New("transient netlink busy")

		exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool { return false }, nil)
		exp.mu.Lock()
		exp.desired = extractEVPNLocalExportDomains19809(cfg)
		exp.mu.Unlock()

		if err := exp.ExportOnce(context.Background()); err == nil {
			t.Fatalf("expected error on transient standby orphan withdrawal failure")
		}
		if src.calls != 0 {
			t.Fatalf("standby sweep must not poll dataplane source, got %d calls", src.calls)
		}

		// Clear transient error and retry: both exporter-shaped orphans must be withdrawn,
		// permanent row must survive.
		backend.withdrawErr = nil
		if err := exp.ExportOnce(context.Background()); err != nil {
			t.Fatalf("retry standby ExportOnce failed: %v", err)
		}
		if got := backend.macsOnLink(102); len(got) != 0 {
			t.Fatalf("after standby orphan sweep remaining exported MACs = %v, want empty", got)
		}
		if _, ok := backend.fdb[102][permMAC]; !ok {
			t.Fatalf("standby orphan sweep unexpectedly removed permanent MAC %s", formatMAC19809(permMAC))
		}

		// Steady-state standby pass must make zero further kernel calls.
		resBefore, listBefore, withBefore := backend.resolveCalls, backend.listCalls, backend.withdrawCall
		if err := exp.ExportOnce(context.Background()); err != nil {
			t.Fatalf("steady-state standby ExportOnce failed: %v", err)
		}
		if backend.resolveCalls != resBefore || backend.listCalls != listBefore || backend.withdrawCall != withBefore {
			t.Fatalf("steady-state standby pass called backend: resolve %d->%d list %d->%d withdraw %d->%d",
				resBefore, backend.resolveCalls, listBefore, backend.listCalls, withBefore, backend.withdrawCall)
		}
	})

	t.Run("fallback_port_preserves_foreign_static_mac", func(t *testing.T) {
		cfg := testEVPNExportConfig19809(10100, 1)
		src := &fakeEVPNLocalMACSource19809{}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {
				VNI:           10100,
				BridgeDomain:  "bd100",
				BridgeIfindex: 100,
				VxlanIfindex:  101,
				LocalIfindex:  102,
				LocalPortName: "eth2",
				DedicatedPort: false,
			},
		})
		foreign, _ := parseUnicastMAC19809("02:cc:dd:ee:ff:01")
		backend.fdb[102] = map[[6]byte]EVPNLocalFDBEntry{
			foreign: {LinkIndex: 102, MAC: foreign, State: unix.NUD_NOARP, Flags: unix.NTF_MASTER},
		}

		exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool { return false }, nil)
		exp.mu.Lock()
		exp.desired = extractEVPNLocalExportDomains19809(cfg)
		exp.mu.Unlock()

		if err := exp.ExportOnce(context.Background()); err != nil {
			t.Fatalf("standby ExportOnce on fallback port: %v", err)
		}
		if got := backend.macsOnLink(102); !slices.Equal(got, []string{"02:cc:dd:ee:ff:01"}) {
			t.Fatalf("standby sweep deleted foreign static MAC on fallback port: got %v", got)
		}
		if backend.withdrawCall != 0 {
			t.Fatalf("expected 0 withdrawals on fallback port, got %d", backend.withdrawCall)
		}
	})
}

// TestEVPNStandbyOrphanSweepNetns20421 exercises real-kernel standby crash
// recovery: an orphaned static MAC on a dedicated twin port is withdrawn by a
// freshly constructed standby exporter without creating twins for absent VNIs (#20421).
func TestEVPNStandbyOrphanSweepNetns20421(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("create private netns (run under testguard-run.sh or unshare -rn): %v", err)
	}
	evpnStandbyOrphanNetnsChild20421(t)
}

func evpnStandbyOrphanNetnsChild20421(t *testing.T) {
	// Simulate a crashed active predecessor: create twin + program one local static MAC.
	cfgActive := testEVPNExportConfig19809(10100, 1)
	orphanMAC := "02:aa:11:22:33:44"
	predSrc := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: orphanMAC, RedundancyGroup: 1},
		},
	}
	pred := NewEVPNLocalMACExporter(predSrc, NetlinkEVPNLocalFDBBackend{}, time.Hour, func(int) bool { return true }, nil)
	pred.mu.Lock()
	pred.desired = extractEVPNLocalExportDomains19809(cfgActive)
	pred.mu.Unlock()
	if err := pred.ExportOnce(context.Background()); err != nil {
		t.Fatalf("predecessor ExportOnce: %v", err)
	}
	// Do NOT call pred.Stop() — simulate SIGKILL crash leaving the FDB row in Linux.

	// Start a brand-new exporter as HA standby (also configured with an uncreated VNI 20200).
	standby := NewEVPNLocalMACExporter(&fakeEVPNLocalMACSource19809{}, NetlinkEVPNLocalFDBBackend{}, time.Hour, func(int) bool { return false }, nil)
	standby.mu.Lock()
	standby.desired = extractEVPNLocalExportDomains19809(cfgActive)
	standby.desired[20200] = EVPNLocalExportDomain{BridgeDomain: "bd200", VNI: 20200, UnderlayRG: 1}
	standby.mu.Unlock()

	if err := standby.ExportOnce(context.Background()); err != nil {
		t.Fatalf("standby recovery ExportOnce: %v", err)
	}

	locLink, err := netlink.LinkByName("bdl10100")
	if err != nil {
		t.Fatalf("lookup bdl10100: %v", err)
	}
	fdbRows, err := NetlinkEVPNLocalFDBBackend{}.ListBridgeFDB(context.Background())
	if err != nil {
		t.Fatalf("ListBridgeFDB: %v", err)
	}
	wantOrphan, _ := net.ParseMAC(orphanMAC)
	for _, row := range fdbRows {
		if row.LinkIndex == locLink.Attrs().Index && string(row.MAC[:]) == string(wantOrphan) && IsExportedLocalFDBEntry(row.Flags, row.State, len(row.MAC)) {
			t.Fatalf("orphaned pre-crash MAC %s survived standby restart on bdl10100", orphanMAC)
		}
	}
	// Standby sweep must NOT have created a brand-new twin for VNI 20200.
	if _, err := netlink.LinkByName("vx20200"); err == nil {
		t.Fatalf("standby startup sweep must not create missing twin vx20200")
	}
}
