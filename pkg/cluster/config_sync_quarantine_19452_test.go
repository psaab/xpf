package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
)

func readSyncMsgTypeWithTimeout19452(t *testing.T, conn net.Conn, timeout time.Duration) (uint8, []byte, bool) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	hdr := make([]byte, syncHeaderSize)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return 0, nil, false
		}
		t.Fatalf("read frame header: %v", err)
	}
	length := binary.LittleEndian.Uint32(hdr[8:12])
	body := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("read frame body: %v", err)
		}
	}
	return hdr[4], body, true
}

func startConfigApplyLoop19452(t *testing.T, s *SessionSync) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.configApplyLoop(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		s.stopConfigApplyGraceTimer()
	})
}

// TestConfigApplyLoopQuarantineWithholdsAckAndAllowsSameGenAuthRepush19452 is
// RED on revert of the ErrConfigSyncQuarantined branch in configApplyLoop:
//   - An unauthenticated config returning ErrConfigSyncQuarantined (directly or
//     via ConfigApplyPendingError.PostApplyErr) must NOT send ConfigApplyAck,
//     must NOT send ConfigApplyNack, must NOT advance lastAppliedConfigGen,
//     must NOT increment ConfigsApplyFailed, must NOT supersede local send
//     debt, and MUST arm #6387 diagnostic health (which raises when quarantine
//     persists past grace and clears on authenticated apply).
//   - A subsequent authenticated delivery of the SAME generation must bypass
//     the duplicate re-ACK fast path, run OnConfigReceivedWithProvenance with
//     authenticated=true, advance lastAppliedConfigGen, clear ConfigStale and
//     #6387 health, and send ConfigApplyAck.
func TestConfigApplyLoopQuarantineWithholdsAckAndAllowsSameGenAuthRepush19452(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		name := "immediate"
		if deferred {
			name = "deferred"
		}
		t.Run(name, func(t *testing.T) {
			localConn, peerConn := tcpPair(t)
			s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
			s.configApplyFailGrace = 25 * time.Millisecond
			s.mu.Lock()
			s.conn0 = localConn
			s.mu.Unlock()
			// Seed local send debt so we can assert quarantine does NOT
			// supersede it, while a full authenticated apply DOES.
			s.recordLastSentConfigGen(77)

			var healthMu sync.Mutex
			var healthFailing bool
			var healthReason string
			healthRaised := make(chan string, 2)
			healthCleared := make(chan struct{}, 2)
			s.OnConfigApplyHealth = func(failing bool, reason string) {
				healthMu.Lock()
				healthFailing = failing
				healthReason = reason
				healthMu.Unlock()
				if failing {
					select {
					case healthRaised <- reason:
					default:
					}
				} else {
					select {
					case healthCleared <- struct{}{}:
					default:
					}
				}
			}

			var unauthCalls, authCalls atomic.Int32
			quarantinedDone := make(chan struct{}, 2)
			s.OnConfigReceivedWithProvenance = func(_ string, _ []configstore.RenameDescriptor, authenticated bool) error {
				if !authenticated {
					unauthCalls.Add(1)
					if deferred {
						ch := make(chan error, 1)
						ch <- nil
						defer func() { quarantinedDone <- struct{}{} }()
						return &ConfigApplyPendingError{
							Completion:   ch,
							PostApplyErr: ErrConfigSyncQuarantined,
						}
					}
					quarantinedDone <- struct{}{}
					return ErrConfigSyncQuarantined
				}
				authCalls.Add(1)
				return nil
			}

			startConfigApplyLoop19452(t, s)

			const gen uint64 = 42
			s.recordRecvConfigGen(gen)
			s.configApplyCh <- configApplyItem{
				gen:           gen,
				text:          "event-options { policy p { plant-class super-user; } }",
				authenticated: false,
				conn:          localConn,
			}
			select {
			case <-quarantinedDone:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for quarantined apply callback")
			}

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && s.ApplyingConfigGen() != 0 {
				time.Sleep(time.Millisecond)
			}
			if got := s.ApplyingConfigGen(); got != 0 {
				t.Fatalf("applyingConfigGen stayed %d after quarantined apply, want 0", got)
			}
			if got := unauthCalls.Load(); got != 1 {
				t.Fatalf("unauthenticated callback calls = %d, want 1", got)
			}

			// #6387 diagnostic health MUST raise once quarantine persists past grace.
			select {
			case reason := <-healthRaised:
				if !strings.Contains(reason, "quarantined") {
					t.Fatalf("OnConfigApplyHealth raise reason = %q, want quarantined reason", reason)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("OnConfigApplyHealth(true, ...) did not fire after quarantine grace elapsed")
			}
			healthMu.Lock()
			failingNow, reasonNow := healthFailing, healthReason
			healthMu.Unlock()
			if !failingNow || !strings.Contains(reasonNow, "quarantined") {
				t.Fatalf("health state = (%v, %q), want (true, quarantined...)", failingNow, reasonNow)
			}

			// Neither ACK nor NACK may be emitted on the wire.
			if msgType, _, got := readSyncMsgTypeWithTimeout19452(t, peerConn, 150*time.Millisecond); got {
				t.Fatalf("quarantined apply unexpectedly wrote wire frame type %d (ACK=%d, NACK=%d)",
					msgType, syncMsgConfigApplyAck, syncMsgConfigApplyNack)
			}
			if got := s.lastAppliedConfigGen.Load(); got != 0 {
				t.Fatalf("lastAppliedConfigGen = %d after quarantined apply, want 0", got)
			}
			if !s.TransferReadiness().ConfigStale() {
				t.Fatal("TransferReadiness().ConfigStale() = false after quarantined apply, want true")
			}
			if got := s.stats.ConfigsApplyFailed.Load(); got != 0 {
				t.Fatalf("ConfigsApplyFailed = %d after quarantined apply, want 0", got)
			}
			if got := s.PendingPeerConfigAckGen(); got != 77 {
				t.Fatalf("PendingPeerConfigAckGen = %d after quarantined apply, want local send debt 77 preserved", got)
			}

			// Re-deliver the SAME generation over an authenticated stream.
			s.configApplyCh <- configApplyItem{
				gen:           gen,
				text:          "event-options { policy p { plant-class super-user; } }",
				authenticated: true,
				conn:          localConn,
			}

			msgType, body, got := readSyncMsgTypeWithTimeout19452(t, peerConn, 3*time.Second)
			if !got {
				t.Fatal("authenticated re-push of same generation never emitted ConfigApplyAck")
			}
			if msgType != syncMsgConfigApplyAck {
				t.Fatalf("wire frame type = %d, want syncMsgConfigApplyAck (%d)", msgType, syncMsgConfigApplyAck)
			}
			if len(body) < 8 || binary.LittleEndian.Uint64(body[:8]) != gen {
				t.Fatalf("ConfigApplyAck gen = %x, want %d", body, gen)
			}
			select {
			case <-healthCleared:
			case <-time.After(2 * time.Second):
				t.Fatal("OnConfigApplyHealth(false, \"\") did not fire after authenticated apply")
			}
			healthMu.Lock()
			failingAfter, reasonAfter := healthFailing, healthReason
			healthMu.Unlock()
			if failingAfter || reasonAfter != "" {
				t.Fatalf("health state after authenticated apply = (%v, %q), want (false, \"\")", failingAfter, reasonAfter)
			}
			if got := authCalls.Load(); got != 1 {
				t.Fatalf("authenticated callback calls = %d, want 1", got)
			}
			if got := s.lastAppliedConfigGen.Load(); got != gen {
				t.Fatalf("lastAppliedConfigGen = %d after authenticated apply, want %d", got, gen)
			}
			if s.TransferReadiness().ConfigStale() {
				t.Fatal("TransferReadiness().ConfigStale() = true after authenticated apply, want false")
			}
			if got := s.PendingPeerConfigAckGen(); got != 0 {
				t.Fatalf("PendingPeerConfigAckGen = %d after authenticated apply, want 0 (superseded)", got)
			}
		})
	}
}

// TestPendingPeerConfigAckGenClearsOnPeerAck19452 pins that
// PendingPeerConfigAckGen returns the owed generation while unacknowledged and
// drops to 0 once peerAppliedConfigGen advances to or past the sent generation.
func TestPendingPeerConfigAckGenClearsOnPeerAck19452(t *testing.T) {
	var nilSS *SessionSync
	if got := nilSS.PendingPeerConfigAckGen(); got != 0 {
		t.Fatalf("nil PendingPeerConfigAckGen() = %d, want 0", got)
	}
	s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	if got := s.PendingPeerConfigAckGen(); got != 0 {
		t.Fatalf("fresh PendingPeerConfigAckGen() = %d, want 0", got)
	}
	s.recordLastSentConfigGen(100)
	if got := s.PendingPeerConfigAckGen(); got != 100 {
		t.Fatalf("unacked PendingPeerConfigAckGen() = %d, want 100", got)
	}
	var ackPayload [8]byte
	binary.LittleEndian.PutUint64(ackPayload[:], 100)
	if !s.handleConfigApplyAck(nil, ackPayload[:]) {
		t.Fatal("handleConfigApplyAck(100) returned false")
	}
	if got := s.PendingPeerConfigAckGen(); got != 0 {
		t.Fatalf("acked PendingPeerConfigAckGen() = %d, want 0", got)
	}
}

// TestDeferredApplyRealErrorOverridesPostApplyErr19452 proves that a real
// deferred publication error still takes the failure+NACK path rather than
// being masked by PostApplyErr (ErrConfigSyncQuarantined).
func TestDeferredApplyRealErrorOverridesPostApplyErr19452(t *testing.T) {
	localConn, peerConn := tcpPair(t)
	s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	s.mu.Lock()
	s.conn0 = localConn
	s.mu.Unlock()

	s.OnConfigReceivedWithProvenance = func(_ string, _ []configstore.RenameDescriptor, _ bool) error {
		ch := make(chan error, 1)
		ch <- errors.New("helper rejected snapshot")
		return &ConfigApplyPendingError{
			Completion:   ch,
			PostApplyErr: ErrConfigSyncQuarantined,
		}
	}

	startConfigApplyLoop19452(t, s)

	const gen uint64 = 55
	s.recordRecvConfigGen(gen)
	s.configApplyCh <- configApplyItem{gen: gen, text: "cfg", authenticated: false, conn: localConn}

	msgType, body, got := readSyncMsgTypeWithTimeout19452(t, peerConn, 3*time.Second)
	if !got {
		t.Fatal("real deferred publication failure did not emit ConfigApplyNack")
	}
	if msgType != syncMsgConfigApplyNack {
		t.Fatalf("wire frame type = %d, want syncMsgConfigApplyNack (%d)", msgType, syncMsgConfigApplyNack)
	}
	if len(body) < 8 || binary.LittleEndian.Uint64(body[:8]) != gen {
		t.Fatalf("ConfigApplyNack gen = %x, want %d", body, gen)
	}
	if got := s.stats.ConfigsApplyFailed.Load(); got != 1 {
		t.Fatalf("ConfigsApplyFailed = %d, want 1", got)
	}
}

// TestOnConnectionAuthUpgradedFiresOnceOnFirstUpgradeNotRotation19452 verifies
// that both initiator (node 0) and responder (node 1) fire
// OnConnectionAuthUpgraded outside writeMu when transitioning from
// unauthenticated to authenticated in place (#6628), and do NOT re-fire on a
// subsequent key rotation over the already-authenticated connection.
func TestOnConnectionAuthUpgradedFiresOnceOnFirstUpgradeNotRotation19452(t *testing.T) {
	const psk1 = "initial-psk-19452"
	const psk2 = "rotated-psk-19452"

	a := newUpgEnd(t, psk1, 0)
	b := newUpgEnd(t, psk1, 1)

	initCh := make(chan struct{}, 4)
	respCh := make(chan struct{}, 4)
	a.s.OnConnectionAuthUpgraded = func() {
		// Acquiring writeMu here proves the callback runs outside writeMu.
		a.s.writeMu.Lock()
		authed := a.ac.authed()
		a.s.writeMu.Unlock()
		if !authed {
			t.Error("initiator OnConnectionAuthUpgraded ran before connection was authed in both directions")
		}
		initCh <- struct{}{}
	}
	b.s.OnConnectionAuthUpgraded = func() {
		b.s.writeMu.Lock()
		authed := b.ac.authed()
		b.s.writeMu.Unlock()
		if !authed {
			t.Error("responder OnConnectionAuthUpgraded ran before connection was authed in both directions")
		}
		respCh <- struct{}{}
	}

	assertFrameSequence(t, runUpgrade(t, a, b), upgradeFrameSequence)

	select {
	case <-initCh:
	case <-time.After(3 * time.Second):
		t.Fatal("initiator OnConnectionAuthUpgraded did not fire on unauthenticated -> authenticated upgrade")
	}
	select {
	case <-respCh:
	case <-time.After(3 * time.Second):
		t.Fatal("responder OnConnectionAuthUpgraded did not fire on unauthenticated -> authenticated upgrade")
	}

	// Rotate to psk2 on both sides (already-authenticated connection).
	a.s.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 0, cluster: upgClusterID})
	b.s.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 1, cluster: upgClusterID})

	assertFrameSequence(t, runUpgrade(t, a, b), upgradeFrameSequence)

	select {
	case <-initCh:
		t.Fatal("initiator OnConnectionAuthUpgraded spuriously fired on key rotation")
	case <-respCh:
		t.Fatal("responder OnConnectionAuthUpgraded spuriously fired on key rotation")
	case <-time.After(150 * time.Millisecond):
	}
}

// TestDualFabricStandbyConnUpgradeDoesNotFireOnConnectionAuthUpgraded19452 is
// RED on revert of the writableConnLocked() == conn gate in
// handleAuthUpgradeProof / handleAuthUpgradeConfirm:
//   - With both conn0 (active writable) and conn1 (standby) installed on a
//     dual-fabric SessionSync, completing #6628 on conn1 while conn0 is still
//     unauthenticated must NOT fire OnConnectionAuthUpgraded.
//   - Completing #6628 on conn0 (the active writable connection) MUST fire
//     OnConnectionAuthUpgraded on both initiator and responder, and concurrent
//     configKeyFromHandshake reads during the upgrade must remain race-free.
func TestDualFabricStandbyConnUpgradeDoesNotFireOnConnectionAuthUpgraded19452(t *testing.T) {
	const psk = "dual-fabric-psk-19452"

	sA := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
	sB := NewSessionSync(":0", "10.0.0.1:4785", &mockSweepDP{})
	sA.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk), node: 0, cluster: upgClusterID})
	sB.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk), node: 1, cluster: upgClusterID})

	localA0, remoteA0 := tcpPair(t)
	localB0, remoteB0 := tcpPair(t)
	acA0 := &authConn{Conn: localA0}
	acB0 := &authConn{Conn: localB0}

	localA1, remoteA1 := tcpPair(t)
	localB1, remoteB1 := tcpPair(t)
	acA1 := &authConn{Conn: localA1}
	acB1 := &authConn{Conn: localB1}

	sA.mu.Lock()
	sA.conn0 = acA0
	sA.conn1 = acA1
	sA.mu.Unlock()
	sB.mu.Lock()
	sB.conn0 = acB0
	sB.conn1 = acB1
	sB.mu.Unlock()

	initCh := make(chan struct{}, 4)
	respCh := make(chan struct{}, 4)
	sA.OnConnectionAuthUpgraded = func() { initCh <- struct{}{} }
	sB.OnConnectionAuthUpgraded = func() { respCh <- struct{}{} }

	endA1 := &upgEnd{s: sA, ac: acA1, wire: remoteA1}
	endB1 := &upgEnd{s: sB, ac: acB1, wire: remoteB1}
	endA0 := &upgEnd{s: sA, ac: acA0, wire: remoteA0}
	endB0 := &upgEnd{s: sB, ac: acB0, wire: remoteB0}

	// Exercise concurrent configKeyFromHandshake reads on conn0 while upgrades
	// proceed, pinning the writeMu snapshot against -race.
	stopReaders := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopReaders:
				return
			default:
				_ = sA.configKeyFromHandshake(acA0)
				_ = sB.configKeyFromHandshake(acB0)
			}
		}
	}()
	defer func() {
		close(stopReaders)
		wg.Wait()
	}()

	// Step 1: upgrade standby conn1 ONLY while active conn0 is unauthenticated.
	if err := sA.beginAuthUpgrade(acA1, 1, []byte(psk), "conn1-first"); err != nil {
		t.Fatalf("beginAuthUpgrade(conn1): %v", err)
	}
	var seq1 []uint8
	seq1 = append(seq1, pump(t, endA1, endB1))
	seq1 = append(seq1, pump(t, endB1, endA1))
	seq1 = append(seq1, pump(t, endA1, endB1))
	assertFrameSequence(t, seq1, upgradeFrameSequence)

	select {
	case <-initCh:
		t.Fatal("initiator OnConnectionAuthUpgraded fired for non-active conn1 while active conn0 is unauthenticated")
	case <-respCh:
		t.Fatal("responder OnConnectionAuthUpgraded fired for non-active conn1 while active conn0 is unauthenticated")
	case <-time.After(150 * time.Millisecond):
	}

	// Step 2: now upgrade active writable conn0 -> callback MUST fire on both ends.
	if err := sA.beginAuthUpgrade(acA0, 0, []byte(psk), "conn0-second"); err != nil {
		t.Fatalf("beginAuthUpgrade(conn0): %v", err)
	}
	var seq0 []uint8
	seq0 = append(seq0, pump(t, endA0, endB0))
	seq0 = append(seq0, pump(t, endB0, endA0))
	seq0 = append(seq0, pump(t, endA0, endB0))
	assertFrameSequence(t, seq0, upgradeFrameSequence)

	select {
	case <-initCh:
	case <-time.After(3 * time.Second):
		t.Fatal("initiator OnConnectionAuthUpgraded did not fire when active conn0 upgraded")
	}
	select {
	case <-respCh:
	case <-time.After(3 * time.Second):
		t.Fatal("responder OnConnectionAuthUpgraded did not fire when active conn0 upgraded")
	}
	if key := sA.configKeyFromHandshake(acA0); len(key) == 0 {
		t.Fatal("configKeyFromHandshake(acA0) = nil after active conn0 upgrade")
	}
}
