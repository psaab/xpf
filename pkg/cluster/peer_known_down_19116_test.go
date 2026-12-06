package cluster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

type fakePeerSync19116 struct {
	connected bool
	fresh     bool
}

func (f *fakePeerSync19116) IsConnected() bool                         { return f.connected }
func (f *fakePeerSync19116) LastPeerReceiveAge() (time.Duration, bool) { return 0, f.fresh }
func (f *fakePeerSync19116) PeerRecentlyActiveWithinSilenceWindow() bool {
	return f.fresh
}
func (f *fakePeerSync19116) TransferChannelGen() uint64 { return 1 }

func makeClusterConfig19116(controlIface, psk string, preempt bool, prio int) *config.ClusterConfig {
	cfg := &config.ClusterConfig{
		ClusterID:          1,
		NodeID:             0,
		ControlInterface:   controlIface,
		HeartbeatInterval:  200,
		HeartbeatThreshold: 5,
		RedundancyGroups: []*config.RedundancyGroup{
			{
				ID:             0,
				Preempt:        preempt,
				NodePriorities: map[int]int{0: prio, 1: 100},
			},
			{
				ID:             1,
				Preempt:        preempt,
				NodePriorities: map[int]int{0: prio, 1: 100},
			},
		},
	}
	if psk != "" {
		cfg.ControlLinkAuthKey = config.NewSecret(psk)
	}
	return cfg
}

func setupIsolatedKnownDown19116(t *testing.T, bootByte byte, startMono int64) (string, *int64, *bootIncarnation) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ha-peer-known-down")
	restorePath := setPeerKnownDownStatePathForTesting(path)
	t.Cleanup(restorePath)

	nowMono := startMono
	origMono := peerKnownDownMonoNow
	peerKnownDownMonoNow = func() int64 { return nowMono }
	t.Cleanup(func() { peerKnownDownMonoNow = origMono })

	var boot bootIncarnation
	for i := range boot {
		boot[i] = bootByte
	}
	origBoot := peerKnownDownBootID
	peerKnownDownBootID = func() bootIncarnation { return boot }
	t.Cleanup(func() { peerKnownDownBootID = origBoot })

	return path, &nowMono, &boot
}

func newTestReceiver19116(m *Manager, startedAt time.Time, startedMono int64) *heartbeatReceiver {
	r := newHeartbeatReceiver(m, nil, 5, 200*time.Millisecond, nil)
	r.startedAt = startedAt
	r.startedAtMono = startedMono
	return r
}

func TestLoneOwnerRestartShortensNeverSeenGrace19116(t *testing.T) {
	// Also place the state file in a not-yet-existing nested directory to
	// prove MkdirAllDurable runs BEFORE withEpochFileLock.
	_, nowMono, _ := setupIsolatedKnownDown19116(t, 0xA1, int64(100*time.Second))
	path := filepath.Join(t.TempDir(), "nested", "sub", "ha-peer-known-down")
	t.Cleanup(setPeerKnownDownStatePathForTesting(path))

	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	// Process 1: sees peer alive, then peer times out -> lone primary.
	m1 := NewManager(0, 1)
	t.Cleanup(m1.Stop)
	m1.UpdateConfigFromBoot(cc)
	m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
	m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
	m1.SetRGReady(0, true, nil)
	m1.SetRGReady(1, true, nil)

	m1.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})
	if !m1.PeerAlive() {
		t.Fatal("precondition: peer must be alive before peer loss")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("peer-known-down file must not exist while peer is alive, got err=%v", err)
	}

	// Peer dies -> m1 becomes lone owner and persists same-boot peer-lost lease.
	m1.handlePeerTimeout()
	if !m1.joinPeerKnownDownPersist(2 * time.Second) {
		t.Fatal("m1 peer-known-down persist worker did not finish")
	}
	if !m1.IsLocalPrimary(0) || !m1.IsLocalPrimary(1) {
		t.Fatal("m1 must own RG0 and RG1 after peer loss")
	}
	rec, present, ok := loadPeerKnownDownState(path)
	if !present || !ok {
		t.Fatalf("expected valid peer-known-down record on disk (present=%v ok=%v)", present, ok)
	}
	if rec.kind != peerKnownDownKindPeerLost {
		t.Fatalf("record kind = %q, want %q", rec.kind, peerKnownDownKindPeerLost)
	}

	// Simulate SIGKILL + restart 6 seconds later within the same OS boot.
	*nowMono += int64(6 * time.Second)

	absentNotified := make(chan struct{}, 1)
	m2 := NewManager(0, 1)
	t.Cleanup(m2.Stop)
	m2.SetOnPeerConfirmedAbsent(func() {
		select {
		case absentNotified <- struct{}{}:
		default:
		}
	})
	m2.UpdateConfigFromBoot(cc)
	// Routine initial applyConfig calling UpdateConfig with the same config must preserve the boot lease.
	m2.UpdateConfig(cc)
	if !m2.PeerKnownDownAtBoot() {
		t.Fatal("m2 must restore valid same-boot peer-known-down lease")
	}
	m2.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
	m2.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
	// Keep RG0/RG1 NOT ready yet to exercise delayed readiness after absence confirmation.

	// Active receiver starts at +6s: must NOT confirm before the full 5s listening floor.
	r := newTestReceiver19116(m2, time.Now().Add(-(peerKnownDownNeverSeenGrace - 500*time.Millisecond)), *nowMono)
	if got := r.neverSeenGrace(); got != peerKnownDownNeverSeenGrace {
		t.Fatalf("neverSeenGrace = %v, want %v", got, peerKnownDownNeverSeenGrace)
	}
	r.checkTimeout()
	if m2.PeerConfirmedAbsent() || m2.IsLocalPrimary(1) {
		t.Fatal("must not confirm peer absent or promote before the 5s listening floor elapses")
	}

	// Once the 5s listening floor elapses with zero heartbeats, absence confirms,
	// callback fires, and RGs remain secondary until readiness clears (cold-boot gate intact).
	r.startedAt = time.Now().Add(-(peerKnownDownNeverSeenGrace + 100*time.Millisecond))
	r.checkTimeout()
	if !m2.PeerConfirmedAbsent() {
		t.Fatal("expected PeerConfirmedAbsent=true after shortened lone-owner grace")
	}
	if peerEverSeen(m2) {
		t.Fatal("peerEverSeen must stay false so the cold-boot readiness gate remains intact")
	}
	if m2.IsLocalPrimary(0) || m2.IsLocalPrimary(1) {
		t.Fatal("unready RGs must remain secondary until readiness clears")
	}
	select {
	case <-absentNotified:
	case <-time.After(2 * time.Second):
		t.Fatal("OnPeerConfirmedAbsent callback did not fire")
	}

	// Readiness clears (as after daemon releases startup sync hold and reconciles):
	// m2 promotes immediately and refreshes the on-disk lease as peer-confirmed-absent.
	*nowMono += int64(2 * time.Second)
	m2.SetRGReady(0, true, nil)
	m2.SetRGReady(1, true, nil)
	if !m2.IsLocalPrimary(0) || !m2.IsLocalPrimary(1) {
		t.Fatal("expected m2 to promote RG0 and RG1 immediately once readiness clears")
	}
	if !m2.joinPeerKnownDownPersist(2 * time.Second) {
		t.Fatal("m2 peer-known-down persist worker did not finish")
	}
	rec2, present2, ok2 := loadPeerKnownDownState(path)
	if !present2 || !ok2 || rec2.kind != peerKnownDownKindConfirmedAbsent || rec2.recordedMono != *nowMono {
		t.Fatalf("second-generation record = (%+v, present=%v, ok=%v), want kind=%q mono=%d",
			rec2, present2, ok2, peerKnownDownKindConfirmedAbsent, *nowMono)
	}

	*nowMono += int64(5 * time.Second)
	m3 := NewManager(0, 1)
	t.Cleanup(m3.Stop)
	m3.UpdateConfigFromBoot(cc)
	if !m3.PeerKnownDownAtBoot() {
		t.Fatal("m3 (second consecutive SIGKILL) must also restore valid same-boot lease")
	}
}

func TestPeerAliveColdBootKeepsFullGraceNoDualActive19116(t *testing.T) {
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	t.Run("os_reboot_different_boot_id_rejects_lease", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xB1, int64(50*time.Second))

		// Prior OS boot wrote a fresh lone-owner lease.
		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)

		// Host reboots: kernel boot_id changes!
		for i := range boot {
			boot[i] = 0xB2
		}
		*nowMono = int64(10 * time.Second)

		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		m2.joinPeerKnownDownPersist(2 * time.Second)
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("OS reboot with different boot_id must NEVER restore peer-known-down lease")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("stale prior-boot lease file should be cleaned up, err=%v", err)
		}
		m2.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m2.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m2.SetRGReady(0, true, nil)
		m2.SetRGReady(1, true, nil)

		r := newTestReceiver19116(m2, time.Now().Add(-15*time.Second), *nowMono)
		if got := r.neverSeenGrace(); got != heartbeatStartupGrace {
			t.Fatalf("cold-boot neverSeenGrace = %v, want %v", got, heartbeatStartupGrace)
		}
		r.checkTimeout()
		if m2.PeerConfirmedAbsent() || m2.IsLocalPrimary(0) || m2.IsLocalPrimary(1) {
			t.Fatal("cold boot must stay secondary at 15s (before 30s grace)")
		}

		// Live peer primary appears at +15s: no dual-active!
		m2.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		if m2.IsLocalPrimary(0) || m2.IsLocalPrimary(1) {
			t.Fatal("dual-active: cold-booted node promoted against live primary peer")
		}
	})

	t.Run("restart_while_peer_alive_has_no_lease", func(t *testing.T) {
		path, nowMono, _ := setupIsolatedKnownDown19116(t, 0xB3, int64(50*time.Second))

		// m1 loses peer (writes lease), then peer recovers (must unlink lease), then m1 is SIGKILLed.
		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("precondition: lease file must exist after peer loss: %v", err)
		}
		// Peer returns alive!
		m1.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		m1.joinPeerKnownDownPersist(2 * time.Second)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("peer heartbeat must unlink lease file, err=%v", err)
		}

		// m1 SIGKILLed while peer is alive -> m2 gets full 30s grace.
		*nowMono += int64(3 * time.Second)
		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("restart after peer was alive must not restore a peer-known-down lease")
		}
		r := newTestReceiver19116(m2, time.Now().Add(-10*time.Second), *nowMono)
		if got := r.neverSeenGrace(); got != heartbeatStartupGrace {
			t.Fatalf("neverSeenGrace = %v, want %v", got, heartbeatStartupGrace)
		}
	})

	t.Run("peer_returns_during_5s_listening_window_prevents_dual_active", func(t *testing.T) {
		path, nowMono, _ := setupIsolatedKnownDown19116(t, 0xB4, int64(50*time.Second))

		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)

		*nowMono += int64(4 * time.Second)
		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		m2.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m2.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m2.SetRGReady(0, true, nil)
		m2.SetRGReady(1, true, nil)
		if !m2.PeerKnownDownAtBoot() {
			t.Fatal("precondition: m2 loaded valid lease")
		}

		// Peer boots up and sends Primary heartbeat at +2s (inside 5s window).
		m2.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		m2.joinPeerKnownDownPersist(2 * time.Second)

		if m2.PeerKnownDownAtBoot() {
			t.Fatal("peer heartbeat must invalidate PeerKnownDownAtBoot")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("peer heartbeat must unlink persisted lease, err=%v", err)
		}
		if m2.IsLocalPrimary(0) || m2.IsLocalPrimary(1) {
			t.Fatal("dual-active: m2 promoted despite peer Primary heartbeat in 5s window")
		}
	})
}

func TestPartitionKeepsFullGraceNoDualActive19116(t *testing.T) {
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	t.Run("udp_partition_with_live_sync_never_writes_lease", func(t *testing.T) {
		path, _, _ := setupIsolatedKnownDown19116(t, 0xC1, int64(80*time.Second))

		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})

		// Control-link UDP partitioned, but fabric TCP session sync is still connected.
		// Force timeout past the 5s suppression cap.
		m1.mu.Lock()
		m1.peerSync = &fakePeerSync19116{connected: true, fresh: false}
		m1.hbSuppressStart = MonotonicNanos() - int64(10*time.Second)
		m1.mu.Unlock()

		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("partial partition (sync connected even without fresh frame) must NOT write lease, err=%v", err)
		}
	})

	t.Run("sync_connected_on_restart_revokes_shortened_grace", func(t *testing.T) {
		path, nowMono, _ := setupIsolatedKnownDown19116(t, 0xC2, int64(80*time.Second))

		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)

		*nowMono += int64(4 * time.Second)
		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		if !m2.PeerKnownDownAtBoot() {
			t.Fatal("precondition: m2 loaded lease")
		}
		m2.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m2.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m2.SetRGReady(0, true, nil)
		m2.SetRGReady(1, true, nil)

		// Session sync connects (connected=true, fresh=false) via fake source: revokes shortened grace.
		m2.mu.Lock()
		m2.peerSync = &fakePeerSync19116{connected: true, fresh: false}
		m2.mu.Unlock()

		r := newTestReceiver19116(m2, time.Now().Add(-10*time.Second), *nowMono)
		if got := r.neverSeenGrace(); got != heartbeatStartupGrace {
			t.Fatalf("with sync connected&&!fresh, neverSeenGrace = %v, want full %v", got, heartbeatStartupGrace)
		}
		r.checkTimeout()
		if m2.PeerConfirmedAbsent() || m2.IsLocalPrimary(1) {
			t.Fatal("dual-active: sync-connected partitioned node must not confirm peer absent at 10s")
		}

		// resetPeerSyncSuppression (OnPeerReconnected path) immediately invalidates boot lease and unlinks disk file.
		m2.resetPeerSyncSuppression()
		m2.joinPeerKnownDownPersist(2 * time.Second)
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("resetPeerSyncSuppression must invalidate PeerKnownDownAtBoot")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("resetPeerSyncSuppression must unlink on-disk lease, err=%v", err)
		}

		// With fresh sync proof, #11566 continues suppressing absence confirmation even past 30s.
		m2.mu.Lock()
		m2.peerSync = &fakePeerSync19116{connected: true, fresh: true}
		m2.mu.Unlock()
		r.startedAt = time.Now().Add(-(heartbeatStartupGrace + 2*time.Second))
		r.checkTimeout()
		if m2.PeerConfirmedAbsent() || m2.IsLocalPrimary(1) {
			t.Fatal("dual-active: fresh sync proof must suppress absence confirmation past 30s")
		}
	})

	t.Run("set_peer_sync_source_already_connected_invalidates_lease", func(t *testing.T) {
		path, nowMono, _ := setupIsolatedKnownDown19116(t, 0xC3, int64(80*time.Second))
		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.UpdateConfigFromBoot(cc)
		m1.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		m1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		m1.SetRGReady(0, true, nil)
		m1.SetRGReady(1, true, nil)
		m1.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m1.handlePeerTimeout()
		m1.joinPeerKnownDownPersist(2 * time.Second)

		*nowMono += int64(2 * time.Second)
		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		if !m2.PeerKnownDownAtBoot() {
			t.Fatal("precondition: m2 loaded lease")
		}
		ss := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
		ss.SetConnectedForTesting(true)
		m2.SetPeerSyncSource(ss)
		m2.joinPeerKnownDownPersist(2 * time.Second)
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("SetPeerSyncSource with connected sync must invalidate PeerKnownDownAtBoot")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("SetPeerSyncSource with connected sync must unlink lease, err=%v", err)
		}
	})
}

func TestDualColdBootKeepsFullGraceNoDualActive19116(t *testing.T) {
	_, nowMono, _ := setupIsolatedKnownDown19116(t, 0xD1, int64(20*time.Second))

	cc0 := makeClusterConfig19116("em0", "test-psk-19116", false, 200)
	cc1 := makeClusterConfig19116("em0", "test-psk-19116", false, 100)
	cc1.NodeID = 1

	n0 := NewManager(0, 1)
	n1 := NewManager(1, 1)
	t.Cleanup(n0.Stop)
	t.Cleanup(n1.Stop)
	n0.UpdateConfigFromBoot(cc0)
	n1.UpdateConfigFromBoot(cc1)

	for _, n := range []*Manager{n0, n1} {
		if n.PeerKnownDownAtBoot() {
			t.Fatalf("node%d must not have peer-known-down lease on dual cold boot", n.NodeID())
		}
		n.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
		n.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
		n.SetRGReady(0, true, nil)
		n.SetRGReady(1, true, nil)
	}

	// Simulate 12s of simultaneous cold-boot control-link disruption on both nodes.
	r0 := newTestReceiver19116(n0, time.Now().Add(-12*time.Second), *nowMono)
	r1 := newTestReceiver19116(n1, time.Now().Add(-12*time.Second), *nowMono)
	r0.checkTimeout()
	r1.checkTimeout()

	if n0.IsLocalPrimary(0) || n0.IsLocalPrimary(1) || n1.IsLocalPrimary(0) || n1.IsLocalPrimary(1) {
		t.Fatal("dual cold boot: neither node may promote at 12s before 30s cold-boot grace")
	}

	// Control link settles at 12s and heartbeats exchange: single owner (node0) elected.
	p0 := n0.buildHeartbeat()
	p1 := n1.buildHeartbeat()
	n0.handlePeerHeartbeat(p1)
	n1.handlePeerHeartbeat(p0)
	// Exchange one more round with post-election state.
	n1.handlePeerHeartbeat(n0.buildHeartbeat())
	n0.handlePeerHeartbeat(n1.buildHeartbeat())

	if !n0.IsLocalPrimary(0) || !n0.IsLocalPrimary(1) {
		t.Fatal("expected higher-priority node0 to own RG0 and RG1 after dual cold boot converges")
	}
	if n1.IsLocalPrimary(0) || n1.IsLocalPrimary(1) {
		t.Fatal("dual-active: node1 also claimed primary on dual cold boot")
	}
}

func TestPeerKnownDownRejectsStaleMismatchedAndHeld19116(t *testing.T) {
	baseMono := int64(200 * time.Second)
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	writeLease := func(t *testing.T, path string, rec peerKnownDownRecord) {
		t.Helper()
		if err := os.WriteFile(path, []byte(formatPeerKnownDownRecord(rec)), 0o600); err != nil {
			t.Fatalf("write lease: %v", err)
		}
	}

	t.Run("expired_lease_rejected", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE1, baseMono)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(peerKnownDownMaxAge+time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.UpdateConfigFromBoot(cc)
		if m.PeerKnownDownAtBoot() {
			t.Fatal("expired lease (>30s) must be rejected")
		}
	})

	t.Run("future_monotonic_timestamp_rejected", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE2, baseMono)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono + int64(time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.UpdateConfigFromBoot(cc)
		if m.PeerKnownDownAtBoot() {
			t.Fatal("future recorded_mono_ns must be rejected")
		}
	})

	t.Run("wrong_cluster_node_iface_key_corrupt_or_symlink_rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(rec *peerKnownDownRecord)
			raw     string
			symlink bool
		}{
			{name: "wrong_cluster", mutate: func(r *peerKnownDownRecord) { r.clusterID = 2 }},
			{name: "wrong_node", mutate: func(r *peerKnownDownRecord) { r.nodeID = 1 }},
			{name: "wrong_iface", mutate: func(r *peerKnownDownRecord) { r.controlIface = "em1" }},
			{name: "wrong_key", mutate: func(r *peerKnownDownRecord) { r.keyDigest = peerKnownDownKeyDigest([]byte("other-psk"), nil) }},
			{name: "corrupt", raw: "v99 garbage\n"},
			{name: "symlink", symlink: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE3, baseMono)
				rec := peerKnownDownRecord{
					bootID:       *boot,
					clusterID:    1,
					nodeID:       0,
					recordedMono: *nowMono - int64(2*time.Second),
					controlIface: "em0",
					keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
					kind:         peerKnownDownKindPeerLost,
				}
				if tc.symlink {
					target := filepath.Join(filepath.Dir(path), "real-lease")
					writeLease(t, target, rec)
					if err := os.Symlink(target, path); err != nil {
						t.Fatal(err)
					}
				} else if tc.raw != "" {
					if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					tc.mutate(&rec)
					writeLease(t, path, rec)
				}
				m := NewManager(0, 1)
				t.Cleanup(m.Stop)
				m.UpdateConfigFromBoot(cc)
				m.joinPeerKnownDownPersist(2 * time.Second)
				if m.PeerKnownDownAtBoot() {
					t.Fatalf("case %s: lease must be rejected", tc.name)
				}
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("case %s: invalid lease path must be unlinked, err=%v", tc.name, err)
				}
			})
		}
	})

	t.Run("kernel_upgrade_hold_before_and_after_boot_invalidates_and_clear_does_not_revive", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE4, baseMono)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(2*time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		// Armed BEFORE boot -> rejected and unlinked.
		m1 := NewManager(0, 1)
		t.Cleanup(m1.Stop)
		m1.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
		m1.UpdateConfigFromBoot(cc)
		m1.joinPeerKnownDownPersist(2 * time.Second)
		if m1.PeerKnownDownAtBoot() {
			t.Fatal("kernel-upgrade candidate hold before boot must reject peer-known-down lease")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("rejected lease must be unlinked, err=%v", err)
		}

		// Armed AFTER loading a valid lease -> invalidated & unlinked, and ClearKernelUpgradeHold does NOT revive it.
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(2*time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		m2 := NewManager(0, 1)
		t.Cleanup(m2.Stop)
		m2.UpdateConfigFromBoot(cc)
		if !m2.PeerKnownDownAtBoot() {
			t.Fatal("precondition: m2 loaded valid lease")
		}
		m2.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
		m2.joinPeerKnownDownPersist(2 * time.Second)
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("SetKernelUpgradeHold after boot must invalidate boot lease")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("SetKernelUpgradeHold must unlink persisted lease, err=%v", err)
		}
		m2.ClearKernelUpgradeHold()
		if m2.PeerKnownDownAtBoot() {
			t.Fatal("ClearKernelUpgradeHold must NOT revive invalidated boot lease")
		}
	})

	t.Run("config_psk_and_iface_changes_unlink_on_disk_lease", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			next *config.ClusterConfig
		}{
			{name: "psk_rotated", next: makeClusterConfig19116("em0", "rotated-psk", false, 200)},
			{name: "iface_changed", next: makeClusterConfig19116("em1", "test-psk-19116", false, 200)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE5, baseMono)
				writeLease(t, path, peerKnownDownRecord{
					bootID:       *boot,
					clusterID:    1,
					nodeID:       0,
					recordedMono: *nowMono - int64(2*time.Second),
					controlIface: "em0",
					keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
					kind:         peerKnownDownKindPeerLost,
				})
				m := NewManager(0, 1)
				t.Cleanup(m.Stop)
				m.UpdateConfigFromBoot(cc)
				if !m.PeerKnownDownAtBoot() {
					t.Fatal("precondition: boot lease loaded")
				}
				m.UpdateConfig(tc.next)
				m.joinPeerKnownDownPersist(2 * time.Second)
				if m.PeerKnownDownAtBoot() {
					t.Fatalf("%s must invalidate boot lease", tc.name)
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("%s must immediately unlink on-disk lease, err=%v", tc.name, err)
				}
			})
		}
	})

	t.Run("unkeyed_16016_election_hold_blocks_load_and_write", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE9, baseMono)
		unkeyedCC := makeClusterConfig19116("em0", "", false, 200)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(2*time.Second),
			controlIface: "em0",
			keyDigest:    "-",
			kind:         peerKnownDownKindPeerLost,
		})
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.unkeyedGrace.expired.Store(true)
		m.UpdateConfigFromBoot(unkeyedCC)
		m.joinPeerKnownDownPersist(2 * time.Second)
		if m.PeerKnownDownAtBoot() {
			t.Fatal("#16016 expired unkeyed election hold must block loading peer-known-down lease")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("rejected lease under #16016 hold must be unlinked, err=%v", err)
		}
		// Force local primary while hold is active: must still refuse to write lease.
		m.mu.Lock()
		m.peerConfirmedAbsent = true
		m.groups[0].State = StatePrimary
		m.maybeSyncPeerKnownDownLocked(true)
		m.mu.Unlock()
		m.joinPeerKnownDownPersist(2 * time.Second)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("#16016 election hold must block writing lease, err=%v", err)
		}
	})

	t.Run("non_owner_with_weight_zero_never_writes_lease", func(t *testing.T) {
		path, _, _ := setupIsolatedKnownDown19116(t, 0xE6, baseMono)
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.UpdateConfigFromBoot(cc)
		m.SetMonitorWeight(0, "ge-0/0/0", true, 255)
		m.SetMonitorWeight(1, "ge-0/0/0", true, 255)
		m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
		m.handlePeerTimeout()
		m.joinPeerKnownDownPersist(2 * time.Second)
		if m.IsLocalPrimary(0) || m.IsLocalPrimary(1) {
			t.Fatal("precondition: weight-0 node must not be primary")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("non-owner must not write peer-known-down lease, err=%v", err)
		}
	})

	t.Run("delayed_receiver_start_past_max_age_reverts_to_30s", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE7, baseMono)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(2*time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.UpdateConfigFromBoot(cc)
		if !m.PeerKnownDownAtBoot() {
			t.Fatal("precondition: boot lease loaded")
		}
		// Receiver starts 35s after recordedMono (past peerKnownDownMaxAge).
		r := newTestReceiver19116(m, time.Now().Add(-6*time.Second), *nowMono+int64(33*time.Second))
		if got := r.neverSeenGrace(); got != heartbeatStartupGrace {
			t.Fatalf("delayed receiver neverSeenGrace = %v, want full %v", got, heartbeatStartupGrace)
		}
	})

	t.Run("shortened_grace_scales_with_large_heartbeat_timeout", func(t *testing.T) {
		if got := shortenedNeverSeenGrace(5, 100*time.Millisecond); got != 5*time.Second {
			t.Fatalf("default timing grace = %v, want 5s", got)
		}
		if got := shortenedNeverSeenGrace(5, 2*time.Second); got != 20*time.Second {
			t.Fatalf("10s timeout grace = %v, want 20s (2*timeout)", got)
		}
		if got := shortenedNeverSeenGrace(10, 5*time.Second); got != heartbeatStartupGrace {
			t.Fatalf("50s timeout grace = %v, want capped %v", got, heartbeatStartupGrace)
		}
	})

	t.Run("no_receiver_manager_clock_keeps_full_neverSeenGrace", func(t *testing.T) {
		path, nowMono, boot := setupIsolatedKnownDown19116(t, 0xE8, baseMono)
		writeLease(t, path, peerKnownDownRecord{
			bootID:       *boot,
			clusterID:    1,
			nodeID:       0,
			recordedMono: *nowMono - int64(2*time.Second),
			controlIface: "em0",
			keyDigest:    peerKnownDownKeyDigest([]byte("test-psk-19116"), nil),
			kind:         peerKnownDownKindPeerLost,
		})
		origGrace := neverSeenGrace
		neverSeenGrace = 80 * time.Millisecond
		t.Cleanup(func() { neverSeenGrace = origGrace })

		absentCh := make(chan struct{}, 1)
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.SetOnPeerConfirmedAbsent(func() {
			select {
			case absentCh <- struct{}{}:
			default:
			}
		})
		start := time.Now()
		m.UpdateConfigFromBoot(cc)
		if !m.PeerKnownDownAtBoot() {
			t.Fatal("precondition: boot lease loaded")
		}
		select {
		case <-absentCh:
		case <-time.After(2 * time.Second):
			t.Fatal("Manager-owned neverSeenTimer did not fire after neverSeenGrace")
		}
		if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
			t.Fatalf("Manager-owned clock fired early at %v (want >= neverSeenGrace=80ms)", elapsed)
		}
		// Must record the non-shortened fallback reason (never falsely claiming shortened receiver grace).
		events := m.history.Events(EventHeartbeat)
		foundTimeout := false
		for _, ev := range events {
			if strings.Contains(ev.Message, "shortened lone-owner restart grace") {
				t.Fatalf("no-receiver fallback must not claim shortened grace, got event %q", ev.Message)
			}
			if ev.Message == "Peer never seen (timeout)" {
				foundTimeout = true
			}
		}
		if !foundTimeout {
			t.Fatalf("expected 'Peer never seen (timeout)' history entry, got %+v", events)
		}
	})
}

func TestPeerKnownDownRefreshDemotionAndClearRetry19116(t *testing.T) {
	path, nowMono, _ := setupIsolatedKnownDown19116(t, 0xF0, int64(100*time.Second))
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	m := NewManager(0, 1)
	t.Cleanup(m.Stop)
	m.UpdateConfigFromBoot(cc)
	m.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
	m.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
	m.SetRGReady(0, true, nil)
	m.SetRGReady(1, true, nil)
	m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
	m.handlePeerTimeout()
	m.joinPeerKnownDownPersist(2 * time.Second)

	rec1, present, ok := loadPeerKnownDownState(path)
	if !present || !ok || rec1.recordedMono != *nowMono {
		t.Fatalf("initial lease = (%+v, present=%v, ok=%v), want mono=%d", rec1, present, ok, *nowMono)
	}

	// Advancing < 5s does NOT rewrite; advancing >= 5s refreshes recordedMono via maybeRefreshPeerKnownDownState.
	*nowMono += int64(2 * time.Second)
	m.maybeRefreshPeerKnownDownState()
	m.joinPeerKnownDownPersist(2 * time.Second)
	recMid, _, _ := loadPeerKnownDownState(path)
	if recMid.recordedMono != rec1.recordedMono {
		t.Fatalf("lease refreshed early at +2s: got %d want %d", recMid.recordedMono, rec1.recordedMono)
	}

	*nowMono += int64(peerKnownDownRefreshInterval)
	m.maybeRefreshPeerKnownDownState()
	m.joinPeerKnownDownPersist(2 * time.Second)
	rec2, _, ok2 := loadPeerKnownDownState(path)
	if !ok2 || rec2.recordedMono != *nowMono {
		t.Fatalf("lease did not refresh after 5s: got (%+v, ok=%v), want mono=%d", rec2, ok2, *nowMono)
	}

	// Inject flock error so demotion's initial clear fails, then restore flock and prove retry unlinks file.
	origFlock := epochFlock
	epochFlock = func(int, int) error { return unix.ENOLCK }
	t.Cleanup(func() { epochFlock = origFlock })

	// Demote all RGs to secondary (weight 0) -> triggers immediate clear attempt (which fails on ENOLCK).
	m.SetMonitorWeight(0, "ge-0/0/0", true, 255)
	m.SetMonitorWeight(1, "ge-0/0/0", true, 255)
	m.joinPeerKnownDownPersist(2 * time.Second)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("precondition: file should remain while flock fails: %v", err)
	}
	if !m.isPeerKnownDownClearPending() {
		t.Fatal("failed clear must keep peerKnownDownClearPending=true for retry")
	}

	// Restore flock, advance past retry interval, call maybeRefreshPeerKnownDownState -> retry unlinks file!
	epochFlock = origFlock
	*nowMono += int64(peerKnownDownRetryInterval + time.Millisecond)
	m.maybeRefreshPeerKnownDownState()
	m.joinPeerKnownDownPersist(2 * time.Second)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("retry after transient flock error must unlink lease file, err=%v", err)
	}
	if m.isPeerKnownDownClearPending() {
		t.Fatal("successful retry must clear peerKnownDownClearPending")
	}
}

func TestPeerKnownDownGenPreventsStaleWriteOverClear19116(t *testing.T) {
	path, _, _ := setupIsolatedKnownDown19116(t, 0xF2, int64(100*time.Second))
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	inHook := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(setPeerKnownDownPersistHookForTest(func() {
		select {
		case <-inHook:
		default:
			close(inHook)
			<-release
		}
	}))

	m := NewManager(0, 1)
	t.Cleanup(m.Stop)
	m.UpdateConfigFromBoot(cc)
	m.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
	m.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
	m.SetRGReady(0, true, nil)
	m.SetRGReady(1, true, nil)
	m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})

	// Trigger write and wait until worker is parked BEFORE lock/write.
	m.handlePeerTimeout()
	select {
	case <-inHook:
	case <-time.After(2 * time.Second):
		t.Fatal("persist worker did not enter hook")
	}

	// Peer returns while write is parked: bumps gen and queues clear.
	m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})
	close(release)
	if !m.joinPeerKnownDownPersist(2 * time.Second) {
		t.Fatal("persist worker did not exit")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale write must not survive concurrent peer-return clear, err=%v", err)
	}
}

func TestPeerKnownDownStopBoundedOnWedgedStore19116(t *testing.T) {
	_, _, _ = setupIsolatedKnownDown19116(t, 0xF1, int64(100*time.Second))
	cc := makeClusterConfig19116("em0", "test-psk-19116", false, 200)

	origBudget := peerKnownDownStopJoinBudget
	peerKnownDownStopJoinBudget = 80 * time.Millisecond
	t.Cleanup(func() { peerKnownDownStopJoinBudget = origBudget })

	inHook := make(chan struct{})
	release := make(chan struct{})
	restoreHook := setPeerKnownDownPersistHookForTest(func() {
		select {
		case <-inHook:
		default:
			close(inHook)
		}
		<-release
	})

	m := NewManager(0, 1)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		m.joinPeerKnownDownPersist(2 * time.Second)
		restoreHook()
	})
	m.UpdateConfigFromBoot(cc)
	m.SetMonitorWeight(0, DataplaneArmMonitorIface, false, 0)
	m.SetMonitorWeight(1, DataplaneArmMonitorIface, false, 0)
	m.SetRGReady(0, true, nil)
	m.SetRGReady(1, true, nil)
	m.handlePeerHeartbeat(&HeartbeatPacket{NodeID: 1, ClusterID: 1})

	// handlePeerTimeout must return immediately even while the async persist worker is parked.
	start := time.Now()
	m.handlePeerTimeout()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("handlePeerTimeout blocked on async persist for %v", elapsed)
	}
	select {
	case <-inHook:
	case <-time.After(2 * time.Second):
		t.Fatal("async persist worker did not start")
	}

	// Call m.Stop() WHILE the worker is STILL parked: Stop must return bounded by peerKnownDownStopJoinBudget.
	stopStart := time.Now()
	m.Stop()
	stopElapsed := time.Since(stopStart)
	if stopElapsed < 60*time.Millisecond || stopElapsed > 500*time.Millisecond {
		t.Fatalf("m.Stop() elapsed = %v, want bounded near %v", stopElapsed, peerKnownDownStopJoinBudget)
	}
}
