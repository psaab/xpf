package routing

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19880: Removing the last EVPN domain when WithdrawLocalMAC transiently fails
// must retain a bounded cleanup worker that automatically retires the survivor
// once netlink recovers and then self-exits; healthy disable must leave neither
// FDB rows nor a running worker immediately.
func TestEVPNLocalExportDisableRetainsCleanupWorkerUntilRecovered19880(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)
	mac1 := [6]byte{0x02, 0xaa, 0x00, 0x00, 0x80, 0x01}
	str1 := formatMAC19809(mac1)

	t.Run("failed_disable_withdrawal_retries_and_self_exits", func(t *testing.T) {
		src := &fakeEVPNLocalMACSource19809{
			rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: str1}},
		}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100", DedicatedPort: true},
		})
		exp := NewEVPNLocalMACExporter(src, backend, 15*time.Millisecond, func(int) bool { return true }, nil)
		defer exp.Stop()

		exp.Apply(context.Background(), cfg)
		deadline := time.Now().Add(2 * time.Second)
		for len(exp.ExportedSnapshot()[10100]) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for initial local MAC export")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Inject transient withdrawal failure and remove the last EVPN domain.
		backend.mu.Lock()
		backend.withdrawErr = errors.New("netlink EBUSY")
		backend.mu.Unlock()
		exp.Apply(context.Background(), &config.Config{})

		if !exp.Running() {
			t.Fatalf("expected bounded cleanup worker to stay running while retirement debt exists")
		}
		if got := backend.macsOnLink(102); len(got) != 1 {
			t.Fatalf("expected FDB entry still present during transient error, got %v", got)
		}

		// Clear transient netlink error -> cleanup worker must retire automatically and self-exit!
		backend.mu.Lock()
		backend.withdrawErr = nil
		backend.mu.Unlock()
		deadline = time.Now().Add(2 * time.Second)
		for len(backend.macsOnLink(102)) > 0 || exp.Running() {
			if time.Now().After(deadline) {
				t.Fatalf("cleanup worker did not drain and exit: fdb=%v running=%v exported=%v",
					backend.macsOnLink(102), exp.Running(), exp.ExportedSnapshot())
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	t.Run("healthy_disable_leaves_no_fdb_and_no_worker", func(t *testing.T) {
		src := &fakeEVPNLocalMACSource19809{
			rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: str1}},
		}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100", DedicatedPort: true},
		})
		exp := NewEVPNLocalMACExporter(src, backend, 15*time.Millisecond, func(int) bool { return true }, nil)
		defer exp.Stop()

		exp.Apply(context.Background(), cfg)
		deadline := time.Now().Add(2 * time.Second)
		for len(exp.ExportedSnapshot()[10100]) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for initial local MAC export")
			}
			time.Sleep(5 * time.Millisecond)
		}

		exp.Apply(context.Background(), &config.Config{})
		if exp.Running() {
			t.Fatalf("healthy zero-domain disable left cleanup worker running")
		}
		if got := backend.macsOnLink(102); len(got) != 0 {
			t.Fatalf("healthy zero-domain disable left FDB entries: %v", got)
		}
	})

	t.Run("stop_clears_running_flag_immediately", func(t *testing.T) {
		src := &fakeEVPNLocalMACSource19809{
			rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: str1}},
		}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100", DedicatedPort: true},
		})
		exp := NewEVPNLocalMACExporter(src, backend, 15*time.Millisecond, func(int) bool { return true }, nil)
		exp.Apply(context.Background(), cfg)
		if !exp.Running() {
			t.Fatalf("expected exporter Running()==true after Apply")
		}
		exp.Stop()
		if exp.Running() {
			t.Fatalf("expected Running()==false after Stop()")
		}
	})

	t.Run("reenable_racing_drain_completion_keeps_worker_alive", func(t *testing.T) {
		src := &fakeEVPNLocalMACSource19809{
			rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: str1}},
		}
		backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
			10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100", DedicatedPort: true},
		})
		exp := NewEVPNLocalMACExporter(src, backend, 15*time.Millisecond, func(int) bool { return true }, nil)
		defer exp.Stop()

		exp.Apply(context.Background(), cfg)
		deadline := time.Now().Add(2 * time.Second)
		for len(exp.ExportedSnapshot()[10100]) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for initial local MAC export")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Trigger draining disable with transient EBUSY.
		backend.mu.Lock()
		backend.withdrawErr = errors.New("netlink EBUSY")
		backend.mu.Unlock()
		exp.Apply(context.Background(), &config.Config{})
		if !exp.Running() {
			t.Fatalf("expected draining cleanup worker running")
		}

		// Install deterministic barrier right before tryStopDrained acquires e.mu.
		atBoundary := make(chan struct{})
		releaseBoundary := make(chan struct{})
		var hooked bool
		exp.mu.Lock()
		exp.beforeTryStopDrainedHook = func() {
			// Pause on the pass right after retirement succeeded (debt == 0).
			if !hooked && len(backend.macsOnLink(102)) == 0 {
				hooked = true
				close(atBoundary)
				<-releaseBoundary
			}
		}
		exp.mu.Unlock()

		// Clear EBUSY so the draining tick retires the last MAC and hits the barrier.
		backend.mu.Lock()
		backend.withdrawErr = nil
		backend.mu.Unlock()
		exp.Nudge()

		select {
		case <-atBoundary:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for draining worker to reach tryStopDrained boundary")
		}

		// Race Apply(cfg) right at drain completion, then release the worker.
		exp.Apply(context.Background(), cfg)
		close(releaseBoundary)

		// Worker MUST stay alive (not strand EVPN enabled with zero worker) and re-export str1!
		deadline = time.Now().Add(2 * time.Second)
		for len(backend.macsOnLink(102)) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("re-enabled exporter did not re-export MAC after drain boundary race: running=%v", exp.Running())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !exp.Running() {
			t.Fatalf("expected exporter Running()==true after concurrent re-enable")
		}
	})
}
