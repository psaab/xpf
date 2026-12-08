package daemon

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"golang.org/x/sync/semaphore"
)

const (
	psk19348KeyA = "cluster-psk-19348-alpha-rotation-key-A"
	psk19348KeyB = "cluster-psk-19348-bravo-rotation-key-B"
)

// pskRotationStore19348 builds a node0 cluster store whose active config holds
// {primary, additional} (with control-link endpoint 127.0.0.1/em0 so the live
// heartbeat preflights pass cleanly and execution reaches #19348). The store is
// returned in configuration mode ready for candidate edits.
func pskRotationStore19348(t *testing.T, activePrimary, activeAdditional string) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	store.SetNodeID(0)
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		"groups node0 chassis cluster node 0",
		"groups node0 chassis cluster peer-address 127.0.0.1",
		"groups node0 interfaces em0 unit 0 family inet address 10.99.19.1/30",
		"groups node1 chassis cluster node 1",
		"groups node1 chassis cluster peer-address 127.0.0.1",
		"groups node1 interfaces em0 unit 0 family inet address 10.99.19.2/30",
		`apply-groups "${node}"`,
		"chassis cluster cluster-id 1",
		"chassis cluster control-interface em0",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 0 node 1 priority 100",
		"chassis cluster authentication-key " + activePrimary,
		"system host-name node0-19348",
	}
	if activeAdditional != "" {
		lines = append(lines, "chassis cluster additional-authentication-key "+activeAdditional)
	}
	for _, line := range lines {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("SetFromInput(%q): %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit baseline: %v", err)
	}
	return store
}

// pskRotationDaemon19348 creates a Daemon wired to store with a live
// cluster.Manager running a real loopback heartbeat receiver on 127.0.0.1:4785.
// Applying a committed config calls running.UpdateConfig so subsequent
// heartbeats hit the newly committed accepted key set in admitFrame.
func pskRotationDaemon19348(t *testing.T, store *configstore.Store) *Daemon {
	t.Helper()
	running := cluster.NewManager(0, 1)
	running.SetSyncTransport("control-link")
	active := store.ActiveConfig()
	if active == nil || active.Chassis.Cluster == nil {
		t.Fatal("precondition: active config must carry chassis cluster")
	}
	running.UpdateConfig(active.Chassis.Cluster)
	if err := running.StartHeartbeat("127.0.0.1", "127.0.0.1", "", "em0"); err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	t.Cleanup(running.StopHeartbeat)

	d := &Daemon{
		store:    store,
		applySem: semaphore.NewWeighted(1),
		cluster:  running,
	}
	d.applyBodyForTest = func(cfg *config.Config) {
		if cfg != nil && cfg.Chassis.Cluster != nil {
			running.UpdateConfig(cfg.Chassis.Cluster)
		}
	}
	return d
}

// sendPeerHeartbeat19348 transmits a MAC-authenticated peer heartbeat over
// loopback UDP to mgr's live heartbeatReceiver and waits deterministically for
// admitFrame to admit it (observed via HeartbeatStats().Received and
// PeerControlKeyID). Zero time.Sleep.
func sendPeerHeartbeat19348(t *testing.T, mgr *cluster.Manager, key string, session, counter uint64) {
	t.Helper()
	wantID := cluster.ControlLinkKeyID([]byte(key))
	pkt := &cluster.HeartbeatPacket{
		NodeID:            1,
		ClusterID:         1,
		HAProtocolVersion: cluster.CurrentHAProtocolVersion,
		Groups: []cluster.HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
		},
	}
	frame := cluster.MarshalHeartbeatAuth(pkt, []byte(key), session, counter)
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cluster.HeartbeatPort})
	if err != nil {
		t.Fatalf("dial loopback heartbeat: %v", err)
	}
	defer conn.Close()

	before := mgr.HeartbeatStats().Received
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("send heartbeat frame: %v", err)
	}

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if mgr.HeartbeatStats().Received > before && mgr.PeerAlive() && mgr.PeerControlKeyID() == wantID {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for peer heartbeat admission (received=%d before=%d alive=%v peerKeyID=%q want=%q recvErrs=%d)",
				mgr.HeartbeatStats().Received, before, mgr.PeerAlive(), mgr.PeerControlKeyID(), wantID, mgr.HeartbeatStats().RecvErrors)
		case <-tick.C:
			if mgr.HeartbeatStats().Received == before {
				_, _ = conn.Write(frame)
			}
		}
	}
}

// sendRejectedPeerHeartbeat19348 transmits a peer heartbeat signed with key and
// waits deterministically for admitFrame to increment RecvErrors (proving the
// key was retired from the runtime accepted set).
func sendRejectedPeerHeartbeat19348(t *testing.T, mgr *cluster.Manager, key string, session, counter uint64) {
	t.Helper()
	pkt := &cluster.HeartbeatPacket{
		NodeID:            1,
		ClusterID:         1,
		HAProtocolVersion: cluster.CurrentHAProtocolVersion,
		Groups: []cluster.HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
		},
	}
	frame := cluster.MarshalHeartbeatAuth(pkt, []byte(key), session, counter)
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cluster.HeartbeatPort})
	if err != nil {
		t.Fatalf("dial loopback heartbeat: %v", err)
	}
	defer conn.Close()

	beforeErrs := mgr.HeartbeatStats().RecvErrors
	beforeRecv := mgr.HeartbeatStats().Received
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("send rejected heartbeat frame: %v", err)
	}

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		stats := mgr.HeartbeatStats()
		if stats.Received > beforeRecv {
			t.Fatalf("retired key heartbeat was ADMITTED (received=%d > %d)", stats.Received, beforeRecv)
		}
		if stats.RecvErrors > beforeErrs {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for rejected heartbeat recvError (errs=%d before=%d)",
				stats.RecvErrors, beforeErrs)
		case <-tick.C:
			_, _ = conn.Write(frame)
		}
	}
}

func assertPeerKeyRefusal19348(t *testing.T, err error, wantPeerKeyID string) {
	t.Helper()
	if err == nil {
		t.Fatalf("commit dropping live peer signing key %s must be REFUSED (#19348)", wantPeerKeyID)
	}
	if !errors.Is(err, errClusterControlKeyPeerStillSigning) {
		t.Fatalf("err = %v, want wrapped errClusterControlKeyPeerStillSigning", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, wantPeerKeyID) {
		t.Fatalf("refusal must name observed peer key ID %q, got: %s", wantPeerKeyID, msg)
	}
	if !strings.Contains(msg, "additional-authentication-key") {
		t.Fatalf("refusal must direct operator to retain additional-authentication-key, got: %s", msg)
	}
	for _, secret := range []string{psk19348KeyA, psk19348KeyB} {
		if strings.Contains(msg, secret) {
			t.Fatalf("refusal must NEVER echo raw key material: %s", msg)
		}
	}
}

// TestPrematureFinalizeRefusedWhilePeerSignsOldKey19348 pins the primary
// #19348 scenario: active={B,+A}, live MAC-verified peer signing A
// (ControlLinkRotationSafeToFinalize()==false). Both plain commit and commit
// confirmed of `delete chassis cluster additional-authentication-key` (-> {B})
// are REFUSED naming id(A), active/candidate are untouched, and live peer
// heartbeats signed with A remain admitted (no peer loss / dual-active).
// Once the peer moves to B, finalize succeeds and retires A.
func TestPrematureFinalizeRefusedWhilePeerSignsOldKey19348(t *testing.T) {
	idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))
	idB := cluster.ControlLinkKeyID([]byte(psk19348KeyB))

	for _, confirmed := range []bool{false, true} {
		name := "commit"
		if confirmed {
			name = "commit_confirmed"
		}
		t.Run(name, func(t *testing.T) {
			store := pskRotationStore19348(t, psk19348KeyB, psk19348KeyA)
			d := pskRotationDaemon19348(t, store)

			// Observe real MAC-verified peer heartbeat signed with A.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A1, 1)
			if d.cluster.ControlLinkRotationSafeToFinalize() {
				t.Fatal("precondition: peer still signing A must report ControlLinkRotationSafeToFinalize() == false")
			}

			// Stage premature finalize: {B,+A} -> {B}.
			if err := store.DeleteFromInput("chassis cluster additional-authentication-key"); err != nil {
				t.Fatalf("delete additional-authentication-key: %v", err)
			}
			activeBefore := store.ActiveTree().Format()
			candidateBefore := store.CandidateTree().Format()

			var err error
			if confirmed {
				_, err = d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
			} else {
				_, err = d.commitAndApply(context.Background(), configstore.InternalCommitter(), "premature finalize", peerSyncNever)
			}
			assertPeerKeyRefusal19348(t, err, idA)

			if got := store.ActiveTree().Format(); got != activeBefore {
				t.Fatalf("refused premature finalize modified active config:\n--- before\n%s\n--- after\n%s", activeBefore, got)
			}
			if got := store.CandidateTree().Format(); got != candidateBefore {
				t.Fatalf("refused premature finalize modified candidate config:\n--- before\n%s\n--- after\n%s", candidateBefore, got)
			}

			// Live peer A-signed heartbeats MUST remain admitted (no peer loss).
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A1, 2)

			// Control arm: peer moves to signing B -> finalize now succeeds and retires A.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyB, 0x19348B1, 1)
			if d.cluster.PeerControlKeyID() != idB || !d.cluster.ControlLinkRotationSafeToFinalize() {
				t.Fatalf("precondition: peer signing B must make rotation safe to finalize (peerKeyID=%q)", d.cluster.PeerControlKeyID())
			}

			if confirmed {
				_, err = d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
			} else {
				_, err = d.commitAndApply(context.Background(), configstore.InternalCommitter(), "safe finalize", peerSyncNever)
			}
			if err != nil {
				t.Fatalf("finalize after peer moved to B (%s) must SUCCEED, got: %v", idB, err)
			}

			// After finalize, B heartbeats are admitted and retired A heartbeats are rejected.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyB, 0x19348B1, 2)
			sendRejectedPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A1, 3)
		})
	}
}

// TestStep3WithoutRestagingOldKeyRefusedAndProperStep3Allowed19348 pins the
// second #19348 defect path: active={A,+B} with live peer signing A.
//   - Stepping straight to {B} (deleting additional-authentication-key while
//     promoting B to primary) passes #16858 (signing direction) but MUST be
//     REFUSED by #19348 naming id(A) on both commit and commit confirmed.
//   - Proper step-3 {A,+B} -> {B,+A} (re-staging A as additional) MUST be
//     ALLOWED and keep peer A-signed heartbeats admitted after UpdateConfig.
func TestStep3WithoutRestagingOldKeyRefusedAndProperStep3Allowed19348(t *testing.T) {
	idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))

	for _, confirmed := range []bool{false, true} {
		name := "commit"
		if confirmed {
			name = "commit_confirmed"
		}
		t.Run(name, func(t *testing.T) {
			store := pskRotationStore19348(t, psk19348KeyA, psk19348KeyB)
			d := pskRotationDaemon19348(t, store)

			// Observe live peer signing A.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A2, 1)

			// Bad step 3: {A,+B} -> {B} without re-staging A as additional.
			if err := store.SetFromInput("chassis cluster authentication-key " + psk19348KeyB); err != nil {
				t.Fatalf("set primary B: %v", err)
			}
			if err := store.DeleteFromInput("chassis cluster additional-authentication-key"); err != nil {
				t.Fatalf("delete additional: %v", err)
			}
			activeBefore := store.ActiveTree().Format()

			var err error
			if confirmed {
				_, err = d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
			} else {
				_, err = d.commitAndApply(context.Background(), configstore.InternalCommitter(), "un-restaged step 3", peerSyncNever)
			}
			assertPeerKeyRefusal19348(t, err, idA)
			if got := store.ActiveTree().Format(); got != activeBefore {
				t.Fatalf("refused un-restaged step 3 modified active config")
			}

			// Peer A heartbeats still admitted.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A2, 2)

			// Proper step 3: re-stage A as additional -> {B,+A}.
			if err := store.SetFromInput("chassis cluster additional-authentication-key " + psk19348KeyA); err != nil {
				t.Fatalf("re-stage additional A: %v", err)
			}
			if confirmed {
				_, err = d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
			} else {
				_, err = d.commitAndApply(context.Background(), configstore.InternalCommitter(), "proper step 3", peerSyncNever)
			}
			if err != nil {
				t.Fatalf("proper step 3 ({A,+B} -> {B,+A}) must SUCCEED while peer signs A, got: %v", err)
			}

			// After UpdateConfig installs {B,+A}, live peer A-signed heartbeats stay admitted.
			sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A2, 3)
			if !d.cluster.PeerAlive() || d.cluster.PeerControlKeyID() != idA {
				t.Fatalf("peer liveness broken after proper step 3: alive=%v peerKeyID=%q", d.cluster.PeerAlive(), d.cluster.PeerControlKeyID())
			}
		})
	}
}

// TestControlArmsUnknownPeerAndDeadPeerAllowFinalize19348 pins the escape
// hatches so an unreachable or dead peer never traps key rotation:
//   - PeerControlKeyID() == "" (UNKNOWN, no verified peer frame seen) -> ALLOWED
//   - Peer timed out (!PeerAlive(), even with stale PeerControlKeyID()==id(A)) -> ALLOWED
//   - Standalone (d.cluster == nil) and cluster teardown (Cluster == nil) -> ALLOWED
func TestControlArmsUnknownPeerAndDeadPeerAllowFinalize19348(t *testing.T) {
	t.Run("peer_unknown_allows_finalize", func(t *testing.T) {
		store := pskRotationStore19348(t, psk19348KeyB, psk19348KeyA)
		d := pskRotationDaemon19348(t, store)

		if got := d.cluster.PeerControlKeyID(); got != "" {
			t.Fatalf("precondition: fresh manager PeerControlKeyID = %q, want empty", got)
		}
		if err := store.DeleteFromInput("chassis cluster additional-authentication-key"); err != nil {
			t.Fatalf("delete additional: %v", err)
		}
		if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "finalize peer unknown", peerSyncNever); err != nil {
			t.Fatalf("finalize with unknown peer key must SUCCEED, got: %v", err)
		}
	})

	t.Run("peer_dead_with_stale_key_id_allows_finalize", func(t *testing.T) {
		store := pskRotationStore19348(t, psk19348KeyB, psk19348KeyA)
		d := pskRotationDaemon19348(t, store)

		idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))
		sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A3, 1)

		// Stop heartbeat receiver so freshness check sees no fresh receiver,
		// then fire peer timeout. PeerControlKeyID retains stale id(A) while
		// PeerAlive becomes false.
		d.cluster.StopHeartbeat()
		d.cluster.HandlePeerTimeoutForTesting()
		if d.cluster.PeerAlive() {
			t.Fatal("precondition: peer must be dead after HandlePeerTimeoutForTesting")
		}
		if got := d.cluster.PeerControlKeyID(); got != idA {
			t.Fatalf("precondition: stale PeerControlKeyID = %q, want %q", got, idA)
		}

		if err := store.DeleteFromInput("chassis cluster additional-authentication-key"); err != nil {
			t.Fatalf("delete additional: %v", err)
		}
		if _, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "finalize dead peer", peerSyncNever); err != nil {
			t.Fatalf("finalize with dead peer (!PeerAlive) must SUCCEED, got: %v", err)
		}
	})

	t.Run("standalone_and_teardown_abstain", func(t *testing.T) {
		candCluster := &config.Config{}
		candCluster.Chassis.Cluster = &config.ClusterConfig{
			ControlLinkAuthKey: config.NewSecret(psk19348KeyB),
		}
		if err := clusterControlKeyAcceptCommitPreflight(nil, candCluster); err != nil {
			t.Fatalf("standalone (running==nil) must abstain, got: %v", err)
		}
		// Exercise teardown with a LIVE peer (LivePeerControlKeyID() == (id(A), true))
		// so removing !clusterTopologyConfigured(newCfg) would fail or panic.
		store := pskRotationStore19348(t, psk19348KeyB, psk19348KeyA)
		d := pskRotationDaemon19348(t, store)
		idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))
		sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A7, 1)
		if id, live := d.cluster.LivePeerControlKeyID(); !live || id != idA {
			t.Fatalf("precondition: LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
		}
		if err := clusterControlKeyAcceptCommitPreflight(d.cluster, &config.Config{}); err != nil {
			t.Fatalf("cluster teardown (cand.Chassis.Cluster==nil) with live peer must abstain, got: %v", err)
		}
		if err := clusterControlKeyAcceptCommitPreflight(d.cluster, nil); err != nil {
			t.Fatalf("nil candidate with live peer must abstain, got: %v", err)
		}
	})
}

// TestRollbackAndLoadOverrideDroppingPeerKeyRefused19348 verifies that
// rollback and load override — which stage candidates promoted via
// commitAndApply — cannot bypass the #19348 accepted-set interlock.
func TestRollbackAndLoadOverrideDroppingPeerKeyRefused19348(t *testing.T) {
	idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))

	t.Run("rollback_to_B_only_refused_while_peer_signs_A", func(t *testing.T) {
		// Commit 1 (rollback slot 1): {B} only.
		// Commit 2 (active): {B,+A}.
		store := pskRotationStore19348(t, psk19348KeyB, "")
		if err := store.SetFromInput("chassis cluster additional-authentication-key " + psk19348KeyA); err != nil {
			t.Fatalf("stage A as additional: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("commit {B,+A}: %v", err)
		}
		d := pskRotationDaemon19348(t, store)
		sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A4, 1)

		if err := store.Rollback(1); err != nil {
			t.Fatalf("Rollback(1): %v", err)
		}
		_, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "rollback to B-only", peerSyncNever)
		assertPeerKeyRefusal19348(t, err, idA)
	})

	t.Run("load_override_B_only_refused_while_peer_signs_A", func(t *testing.T) {
		store := pskRotationStore19348(t, psk19348KeyB, "")
		bOnlyText := store.ActiveTree().Format()
		if err := store.SetFromInput("chassis cluster additional-authentication-key " + psk19348KeyA); err != nil {
			t.Fatalf("stage A as additional: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("commit {B,+A}: %v", err)
		}
		d := pskRotationDaemon19348(t, store)
		sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A5, 1)

		if err := store.LoadOverride(bOnlyText); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		_, err := d.commitAndApply(context.Background(), configstore.InternalCommitter(), "load override B-only", peerSyncNever)
		assertPeerKeyRefusal19348(t, err, idA)
	})
}

// TestPeerConfigSyncNeverBrickedByAcceptedKeyInterlock19348 verifies that
// peer-driven SyncApply (syncAndApply) is NEVER blocked by the #19348
// operator-commit interlock (#1960 no-brick, consistent with #16858).
func TestPeerConfigSyncNeverBrickedByAcceptedKeyInterlock19348(t *testing.T) {
	store := pskRotationStore19348(t, psk19348KeyB, "")
	bOnlyText := store.ActiveTree().Format()
	if err := store.SetFromInput("chassis cluster additional-authentication-key " + psk19348KeyA); err != nil {
		t.Fatalf("stage A: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit {B,+A}: %v", err)
	}
	store.ExitConfigure()

	d := pskRotationDaemon19348(t, store)
	sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A6, 1)

	// Peer pushes {B} via authenticated config-sync: must NOT be refused by #19348.
	applyCtx := context.WithValue(context.Background(), configSyncApplyAdmissionContextKey{}, false)
	compiled, err := d.syncAndApplyWithAncestry(applyCtx, bOnlyText, nil, nil)
	if err != nil {
		t.Fatalf("peer syncAndApplyWithAncestry must never be bricked by #19348, got: %v", err)
	}
	if compiled == nil || compiled.Chassis.Cluster == nil || compiled.Chassis.Cluster.ControlLinkAuthKeyAlt.Reveal() != "" {
		t.Fatalf("expected peer-synced {B} config to install cleanly, got %+v", compiled)
	}
}

// TestNestedCommitConfirmedRollbackTargetDroppingPeerKeyRefused19348 verifies
// that a nested `commit confirmed` whose candidate accepts the live peer's key
// ({B,+A}) but whose retained rollback target ({B}) omits the live peer's
// observed signing key (id(A)) is REFUSED before arming (because a timeout
// rollback would unconditionally install {B} and drop peer heartbeats), and
// SUCCEEDS once the peer moves to signing B (#19348).
func TestNestedCommitConfirmedRollbackTargetDroppingPeerKeyRefused19348(t *testing.T) {
	idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))
	idB := cluster.ControlLinkKeyID([]byte(psk19348KeyB))

	// Commit 0 (active): {B} only. Peer is unknown initially.
	store := pskRotationStore19348(t, psk19348KeyB, "")
	d := pskRotationDaemon19348(t, store)

	// Arm 1: `commit confirmed` staging {B,+A}. Active becomes {B,+A};
	// retained rollbackTarget is {B}.
	if err := store.SetFromInput("chassis cluster additional-authentication-key " + psk19348KeyA); err != nil {
		t.Fatalf("stage additional A: %v", err)
	}
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
		t.Fatalf("first commit confirmed {B} -> {B,+A} with unknown peer must succeed, got: %v", err)
	}

	// Live peer is now observed signing A on the active {B,+A} config.
	sendPeerHeartbeat19348(t, d.cluster, psk19348KeyA, 0x19348A8, 1)

	// Arm 2 (nested `commit confirmed`): candidate still accepts {B,+A}, only
	// changing host-name, so candidate preflight passes — but retained
	// rollbackTarget {B} drops A and MUST be refused.
	if err := store.SetFromInput("system host-name node0-nested-19348"); err != nil {
		t.Fatalf("set host-name: %v", err)
	}
	_, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever)
	assertPeerKeyRefusal19348(t, err, idA)
	if !strings.Contains(err.Error(), "rollback target") {
		t.Fatalf("nested commit confirmed refusal should identify rollback target, got: %v", err)
	}

	// Control arm: once peer moves to B, retained rollbackTarget {B} accepts B
	// and the nested commit confirmed succeeds.
	sendPeerHeartbeat19348(t, d.cluster, psk19348KeyB, 0x19348B8, 1)
	if d.cluster.PeerControlKeyID() != idB {
		t.Fatalf("precondition: peer must now be observed signing B (%s), got %q", idB, d.cluster.PeerControlKeyID())
	}
	if _, err := d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 5, peerSyncNever); err != nil {
		t.Fatalf("nested commit confirmed after peer moved to B must succeed, got: %v", err)
	}
}

// TestFabricTransportPreflightErrorWording19348 verifies that in explicit
// fabric-transport mode (where no control-link heartbeat runs), refusal wording
// describes peer session-sync authentication rather than falsely claiming
// heartbeat rejection.
func TestFabricTransportPreflightErrorWording19348(t *testing.T) {
	idA := cluster.ControlLinkKeyID([]byte(psk19348KeyA))

	mgr0 := cluster.NewManager(0, 1)
	mgr0.UpdateConfig(&config.ClusterConfig{
		ControlLinkAuthKey:    config.NewSecret(psk19348KeyB),
		ControlLinkAuthKeyAlt: config.NewSecret(psk19348KeyA),
	})
	mgr1 := cluster.NewManager(1, 1)
	mgr1.UpdateConfig(&config.ClusterConfig{
		ControlLinkAuthKey:    config.NewSecret(psk19348KeyA),
		ControlLinkAuthKeyAlt: config.NewSecret(psk19348KeyB),
	})

	addr0 := freeTCPAddr18648(t)
	addr1 := freeTCPAddr18648(t)
	// Ensure addr1.Port < addr0.Port so shouldInitiateFabricDial makes s1 the
	// dialer (initiator signing A) and s0 the listener (responder observing id(A)).
	if netip.MustParseAddrPort(addr1).Port() > netip.MustParseAddrPort(addr0).Port() {
		addr0, addr1 = addr1, addr0
	}
	s0 := cluster.NewSessionSync(addr0, addr1, nil)
	s0.SetAuthProvider(mgr0)
	s1 := cluster.NewSessionSync(addr1, addr0, nil)
	s1.SetAuthProvider(mgr1)
	mgr0.SetSyncTransport("fabric")
	mgr0.SetSyncStats(s0)

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		s1.Stop()
		s0.Stop()
	}()
	if err := s0.Start(ctx); err != nil {
		t.Fatalf("start responder sync: %v", err)
	}
	if err := s1.Start(ctx); err != nil {
		t.Fatalf("start initiator sync: %v", err)
	}

	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if id, live := mgr0.LivePeerControlKeyID(); live && id == idA {
			break
		}
		select {
		case <-deadline.C:
			id, live := mgr0.LivePeerControlKeyID()
			t.Fatalf("timed out waiting for fabric sync responder observation (connected=%v live=(%q, %v) want=%q)",
				s0.IsConnected(), id, live, idA)
		case <-tick.C:
		}
	}

	candBOnly := &config.Config{}
	candBOnly.Chassis.Cluster = &config.ClusterConfig{
		ClusterID:          1,
		ControlLinkAuthKey: config.NewSecret(psk19348KeyB),
	}
	err := clusterControlKeyAcceptCommitPreflight(mgr0, candBOnly)
	assertPeerKeyRefusal19348(t, err, idA)
	if strings.Contains(err.Error(), "heartbeats") {
		t.Fatalf("fabric-transport refusal must not falsely mention heartbeats, got: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "session-sync") {
		t.Fatalf("fabric-transport refusal must mention session-sync, got: %s", err.Error())
	}
}

// TestControlKeyAcceptPreflightWiring19348 structurally binds that
// clusterControlKeyAcceptCommitPreflight is wired in BOTH operator commit
// paths (commitAndApply once for candidate, commitConfirmedAndApply twice for
// candidate + rollback target) and intentionally NOT wired in syncAndApply
// (peer config-sync must never be bricked).
func TestControlKeyAcceptPreflightWiring19348(t *testing.T) {
	const file = "daemon_apply_commit.go"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	calls := map[string]int{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if ok && id.Name == "clusterControlKeyAcceptCommitPreflight" {
				calls[fn.Name.Name]++
			}
			return true
		})
	}
	if calls["commitAndApply"] != 1 {
		t.Errorf("#19348: commitAndApply calls clusterControlKeyAcceptCommitPreflight %d times, want 1", calls["commitAndApply"])
	}
	if calls["commitConfirmedAndApply"] != 2 {
		t.Errorf("#19348: commitConfirmedAndApply calls clusterControlKeyAcceptCommitPreflight %d times, want 2 (candidate + rollback target)", calls["commitConfirmedAndApply"])
	}
	if calls["syncAndApplyWithAncestry"] != 0 {
		t.Errorf("#19348: syncAndApplyWithAncestry must NOT call clusterControlKeyAcceptCommitPreflight (got %d); peer config-sync must not be bricked", calls["syncAndApplyWithAncestry"])
	}
	if len(calls) != 2 {
		t.Errorf("#19348: unexpected wiring sites %v, want only commitAndApply and commitConfirmedAndApply", calls)
	}
}
