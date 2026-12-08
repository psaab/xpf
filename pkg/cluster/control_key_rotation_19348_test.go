package cluster

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestLivePeerControlKeyIDTracksHeartbeatLiveness19348 pins the #19348
// runtime primitive consumed by daemon commit preflights:
//   - before any authenticated frame -> ("", false)
//   - live MAC-verified heartbeat under A -> (id(A), true)
//   - live MAC-verified heartbeat under B -> (id(B), true)
//   - peer timeout clears peerAlive while retaining peerControlKeyID ->
//     LivePeerControlKeyID reports ("", false) so a dead peer never traps
//     operator key rotation.
func TestLivePeerControlKeyIDTracksHeartbeatLiveness19348(t *testing.T) {
	n := newRotNode(t, 0)
	n.commit(rotKeyB, rotKeyA)

	if id, live := n.m.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("before any heartbeat: LivePeerControlKeyID = (%q, %v), want (\"\", false)", id, live)
	}

	idA := ControlLinkKeyID(rotKeyA)
	idB := ControlLinkKeyID(rotKeyB)
	if idA == "" || idB == "" || idA == idB {
		t.Fatalf("ControlLinkKeyID must produce distinct non-empty IDs: A=%q B=%q", idA, idB)
	}

	if !n.accepts(t, MarshalHeartbeatAuth(samplePkt(), rotKeyA, 0x19348A, 1)) {
		t.Fatal("mid-rotation node must admit peer heartbeat signed with A")
	}
	if !n.m.PeerAlive() {
		t.Fatal("precondition: admitted heartbeat must mark peer alive")
	}
	if n.m.ControlLinkRotationSafeToFinalize() {
		t.Fatal("precondition: peer signing A must not be safe to finalize")
	}
	if id, live := n.m.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("live peer signing A: LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
	}

	if !n.accepts(t, MarshalHeartbeatAuth(samplePkt(), rotKeyB, 0x19348B, 1)) {
		t.Fatal("mid-rotation node must admit peer heartbeat signed with B")
	}
	if !n.m.ControlLinkRotationSafeToFinalize() {
		t.Fatal("precondition: peer signing B must be safe to finalize")
	}
	if id, live := n.m.LivePeerControlKeyID(); !live || id != idB {
		t.Fatalf("live peer signing B: LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idB)
	}

	// Peer rolls back to A, then dies: PeerControlKeyID retains stale id(A),
	// but LivePeerControlKeyID must report not-live once handlePeerTimeout
	// clears peerAlive.
	if !n.accepts(t, MarshalHeartbeatAuth(samplePkt(), rotKeyA, 0x19348A, 2)) {
		t.Fatal("peer rollback to A must still be admitted before finalize")
	}
	n.r.lastSeen.Store(0)
	n.m.handlePeerTimeout()
	if n.m.PeerAlive() {
		t.Fatal("precondition: handlePeerTimeout must clear PeerAlive")
	}
	if got := n.m.PeerControlKeyID(); got != idA {
		t.Fatalf("precondition: PeerControlKeyID should retain last seen %q after timeout, got %q", idA, got)
	}
	if id, live := n.m.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("dead peer with stale PeerControlKeyID: LivePeerControlKeyID = (%q, %v), want (\"\", false)", id, live)
	}
}

// TestLivePeerControlKeyIDFabricTransport19348 pins fabric-transport mode
// (no heartbeat runs): when SetSyncTransport("fabric") is active and the
// session-sync responder observed the peer signing A, LivePeerControlKeyID
// tracks sync connection liveness.
func TestLivePeerControlKeyIDFabricTransport19348(t *testing.T) {
	m0 := rotationManager16859(t, 0, rotKeyA, rotKeyB) // peer signs A
	m1 := rotationManager16859(t, 1, rotKeyB, rotKeyA) // local signs B, accepts B+A
	s0 := rotationSync16859(m0)
	s1 := rotationSync16859(m1)
	m1.SetSyncTransport("fabric")
	m1.SetSyncStats(s1)

	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()
	ach := runHandshake(s0, ca, true)
	bch := runHandshake(s1, cb, false)
	ar, br := <-ach, <-bch
	if ar.err != nil || br.err != nil {
		t.Fatalf("authenticated session-sync handshake failed: initiator=%v responder=%v", ar.err, br.err)
	}

	idA := ControlLinkKeyID(rotKeyA)
	if got := m1.PeerControlKeyID(); got != idA {
		t.Fatalf("responder PeerControlKeyID = %q, want %q", got, idA)
	}
	if m1.PeerAlive() {
		t.Fatal("precondition: fabric transport has no heartbeat, PeerAlive must be false")
	}

	s1.SetConnectedForTesting(true)
	if id, live := m1.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("connected fabric peer signing A: LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
	}

	s1.SetConnectedForTesting(false)
	if id, live := m1.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("disconnected fabric peer: LivePeerControlKeyID = (%q, %v), want (\"\", false)", id, live)
	}

	var nilMgr *Manager
	if id, live := nilMgr.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("nil manager: LivePeerControlKeyID = (%q, %v), want (\"\", false)", id, live)
	}
}

// TestLivePeerControlKeyIDStoppedHeartbeatAbstains19348 pins the #19348
// review-fold invariant: StopHeartbeat() (and failed RestartHeartbeat /
// enterBootstrapMode) nils m.hbReceiver while leaving m.peerAlive == true,
// with no timeoutLoop left to clear peerAlive. LivePeerControlKeyID MUST
// require m.hbReceiver != nil and report ("", false).
func TestLivePeerControlKeyIDStoppedHeartbeatAbstains19348(t *testing.T) {
	m := NewManager(0, 42)
	m.UpdateConfig(&config.ClusterConfig{
		ControlLinkAuthKey:    config.NewSecret(string(rotKeyB)),
		ControlLinkAuthKeyAlt: config.NewSecret(string(rotKeyA)),
	})
	if err := m.StartHeartbeat("127.0.0.1", "127.0.0.1", "", ""); err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	t.Cleanup(m.StopHeartbeat)
	idA := ControlLinkKeyID(rotKeyA)

	m.mu.RLock()
	r := m.hbReceiver
	m.mu.RUnlock()
	if r == nil {
		t.Fatal("precondition: StartHeartbeat must publish hbReceiver")
	}
	frame := MarshalHeartbeatAuth(samplePkt(), rotKeyA, 0x19348C, 1)
	pkt, err := UnmarshalHeartbeat(frame)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !r.admitFrame(frame, pkt) {
		t.Fatal("precondition: peer heartbeat signed with A must be admitted")
	}
	if id, live := m.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("precondition: live peer signing A = (%q, %v), want (%q, true)", id, live, idA)
	}

	m.StopHeartbeat()
	if !m.PeerAlive() {
		t.Fatal("precondition: StopHeartbeat leaves peerAlive true until a receiver times out")
	}
	if got := m.PeerControlKeyID(); got != idA {
		t.Fatalf("precondition: PeerControlKeyID retains %q after StopHeartbeat, got %q", idA, got)
	}
	if id, live := m.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("stopped heartbeat (hbReceiver==nil) with stale peerAlive: LivePeerControlKeyID = (%q, %v), want (\"\", false)", id, live)
	}
}

// TestLivePeerControlKeyIDFabricInitiatorRekeyClearsStaleKey19348 pins the
// #19348 review-fold invariant for fabric-transport Step-3 -> Step-5 rotation:
// node0 may record id(A) as connect-responder at boot, then during rotation
// node0 acts as the in-place upgrade INITIATOR (localNode < 1-localNode) under
// key B (calling recordAuthenticatedPeer() with no key). That initiator-side
// rekey MUST clear syncPeerControlKeyID so node0 is NOT permanently locked out
// of Step-5 finalize {B} (while responder node1 observes id(B)).
func TestLivePeerControlKeyIDFabricInitiatorRekeyClearsStaleKey19348(t *testing.T) {
	m0 := rotationManager16859(t, 0, rotKeyB, rotKeyA)
	m1 := rotationManager16859(t, 1, rotKeyA, rotKeyB)
	s0 := rotationSync16859(m0)
	s1 := rotationSync16859(m1)
	m0.SetSyncTransport("fabric")
	m0.SetSyncStats(s0)
	m1.SetSyncTransport("fabric")
	m1.SetSyncStats(s1)

	// Phase 1: node1 (still signing A) initiates to node0 -> node0 is responder
	// and observes id(A) live on the connected fabric sync session.
	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()
	ach := runHandshake(s1, ca, true)
	bch := runHandshake(s0, cb, false)
	ar, br := <-ach, <-bch
	if ar.err != nil || br.err != nil {
		t.Fatalf("initial connect handshake failed: initiator=%v responder=%v", ar.err, br.err)
	}
	s0.SetConnectedForTesting(true)
	idA := ControlLinkKeyID(rotKeyA)
	idB := ControlLinkKeyID(rotKeyB)
	if id, live := m0.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("precondition: responder node0 LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
	}

	// Phase 2: Step 4 — node1 also moves to {B,+A}. node0 initiates an in-place
	// #6628 auth upgrade under B to node1.
	m1 = rotationManager16859(t, 1, rotKeyB, rotKeyA)
	m1.SetSyncTransport("fabric")
	newEnd := func(m *Manager) *upgEnd {
		s := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		s.SetAuthProvider(m)
		local, remote := tcpPair(t)
		ac := &authConn{Conn: local}
		s.mu.Lock()
		s.conn0 = ac
		s.mu.Unlock()
		s.SetConnectedForTesting(true)
		return &upgEnd{s: s, ac: ac, wire: remote}
	}
	a := newEnd(m0)
	b := newEnd(m1)
	m1.SetSyncStats(b.s)
	// Wire s0 as active syncStats for m0? Note: SetSyncStats resets
	// syncPeerControlKeyID on replacement, so keep m0's existing syncStats=s0
	// (already connected) while a.s shares AuthProvider=m0 to prove that the
	// initiator upgrade itself clears syncPeerControlKeyID even on the SAME
	// SessionSync connection!
	assertFrameSequence(t, runUpgrade(t, a, b), upgradeFrameSequence)

	if id, live := m0.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("after initiator-side in-place rekey to B, node0 must NOT remain stuck on stale %q: got (%q, %v)", idA, id, live)
	}
	if id, live := m1.LivePeerControlKeyID(); !live || id != idB {
		t.Fatalf("upgrade responder node1 LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idB)
	}
}

// TestLivePeerControlKeyIDFabricDisconnectAndTransportSwitchClearStaleKey19348
// verifies that full sync disconnect (handleDisconnect) and
// SetSyncTransport("fabric") invalidate any prior syncPeerControlKeyID so a
// later reconnect as initiator under a new key cannot resurrect stale id(A).
func TestLivePeerControlKeyIDFabricDisconnectAndTransportSwitchClearStaleKey19348(t *testing.T) {
	m0 := rotationManager16859(t, 0, rotKeyB, rotKeyA)
	m1 := rotationManager16859(t, 1, rotKeyA, rotKeyB)
	s0 := rotationSync16859(m0)
	s1 := rotationSync16859(m1)
	m0.SetSyncTransport("fabric")
	m0.SetSyncStats(s0)

	// Connect-responder on node0 records id(A).
	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()
	ach := runHandshake(s1, ca, true)
	bch := runHandshake(s0, cb, false)
	if ar, br := <-ach, <-bch; ar.err != nil || br.err != nil {
		t.Fatalf("connect handshake failed: initiator=%v responder=%v", ar.err, br.err)
	}

	// Install a real conn0 on s0, mark connected, verify live id(A).
	local, remote := tcpPair(t)
	defer remote.Close()
	ac := &authConn{Conn: local}
	s0.mu.Lock()
	s0.conn0 = ac
	s0.stats.Connected.Store(true)
	s0.mu.Unlock()

	idA := ControlLinkKeyID(rotKeyA)
	if id, live := m0.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("precondition: connected responder LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
	}

	// Full sync disconnect retires the prior connection's key observation.
	s0.handleDisconnect(ac)
	if s0.IsConnected() {
		t.Fatal("precondition: handleDisconnect must mark s0 disconnected")
	}
	// Even if a subsequent reconnect happens without another responder handshake
	// (e.g. connect-initiator under B, or unkeyed reconnect), stale id(A) MUST
	// NOT be reported live.
	s0.SetConnectedForTesting(true)
	if id, live := m0.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("post-disconnect reconnect must not report stale %q live: got (%q, %v)", idA, id, live)
	}

	// Re-arm responder observation, then verify SetSyncTransport("fabric") also clears it.
	ca2, cb2 := net.Pipe()
	defer ca2.Close()
	defer cb2.Close()
	ach2 := runHandshake(s1, ca2, true)
	bch2 := runHandshake(s0, cb2, false)
	if ar, br := <-ach2, <-bch2; ar.err != nil || br.err != nil {
		t.Fatalf("second connect handshake failed: initiator=%v responder=%v", ar.err, br.err)
	}
	if id, live := m0.LivePeerControlKeyID(); !live || id != idA {
		t.Fatalf("precondition: re-armed responder LivePeerControlKeyID = (%q, %v), want (%q, true)", id, live, idA)
	}
	m0.SetSyncTransport("fabric")
	if id, live := m0.LivePeerControlKeyID(); live || id != "" {
		t.Fatalf("SetSyncTransport(\"fabric\") must clear stale syncPeerControlKeyID: got (%q, %v)", id, live)
	}
}
