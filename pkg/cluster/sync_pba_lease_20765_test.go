package cluster

import (
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestQueuePBABlockLeasesDistinguishesNoConnAndFailsOverToPrimedSurvivor20765
// pins #20765 at the SessionSync layer:
//   - QueuePBABlockLeases with no active connection (including unlearned
//     peerSnapshotProtocol==0 and post-handleDisconnect state) or connected
//     mid-handshake with unlearned capabilities returns
//     ErrPBABlockLeaseNotConnected (never nil) so callers retain empty-flush debt.
//   - A connected learned legacy peer (< MinProtocolPBABlockLease) returns nil
//     without writing unsupported message type 55.
//   - With two primed fabrics (fab0 + fab1), a write failure on fab0 disconnects
//     only fab0 without re-firing OnPeerConnected, and the next retry call
//     writes the empty withdrawal snapshot onto surviving fab1.
func TestQueuePBABlockLeasesDistinguishesNoConnAndFailsOverToPrimedSurvivor20765(t *testing.T) {
	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)

	// Genuinely disconnected SessionSync with unlearned peerSnapshotProtocol==0
	// must return ErrPBABlockLeaseNotConnected (never nil).
	if err := sender.QueuePBABlockLeases(nil); !errors.Is(err, ErrPBABlockLeaseNotConnected) {
		t.Fatalf("QueuePBABlockLeases(disconnected, unlearned) = %v, want ErrPBABlockLeaseNotConnected", err)
	}

	// Connected mid-handshake with unlearned capabilities must also return
	// ErrPBABlockLeaseNotConnected rather than silently dropping empty debt.
	unlearnedLocal, unlearnedPeer := net.Pipe()
	sender.installConn(0, unlearnedLocal)
	if err := sender.QueuePBABlockLeases(nil); !errors.Is(err, ErrPBABlockLeaseNotConnected) {
		t.Fatalf("QueuePBABlockLeases(connected, unlearned) = %v, want ErrPBABlockLeaseNotConnected", err)
	}

	// Connected learned legacy peer (< MinProtocolPBABlockLease) must return nil
	// without writing any frame.
	sender.peerSnaps.peerSnapshotProtocol.Store(userspace.MinProtocolPBABlockLease - 1)
	if err := sender.QueuePBABlockLeases(nil); err != nil {
		t.Fatalf("QueuePBABlockLeases(connected, legacy peer) = %v, want nil", err)
	}

	// Real handleDisconnect zeroes peerSnapshotProtocol and removes the conn;
	// subsequent QueuePBABlockLeases must return ErrPBABlockLeaseNotConnected.
	sender.handleDisconnect(unlearnedLocal)
	_ = unlearnedPeer.Close()
	if sender.PeerSnapshotProtocolVersion() != 0 {
		t.Fatalf("post-handleDisconnect peerSnapshotProtocol = %d, want 0", sender.PeerSnapshotProtocolVersion())
	}
	if err := sender.QueuePBABlockLeases(nil); !errors.Is(err, ErrPBABlockLeaseNotConnected) {
		t.Fatalf("QueuePBABlockLeases(post-handleDisconnect) = %v, want ErrPBABlockLeaseNotConnected", err)
	}

	// Disconnected even with a stale non-zero protocol version still fails closed.
	sender.peerSnaps.peerSnapshotProtocol.Store(userspace.MinProtocolPBABlockLease)
	if err := sender.QueuePBABlockLeases(nil); !errors.Is(err, ErrPBABlockLeaseNotConnected) {
		t.Fatalf("QueuePBABlockLeases(disconnected, capable) = %v, want ErrPBABlockLeaseNotConnected", err)
	}

	var reconnectCalls atomic.Int32
	sender.OnPeerConnected = func() {
		reconnectCalls.Add(1)
	}

	// Prime two fabrics: fab0 and fab1.
	fab0Local, fab0Peer := net.Pipe()
	fab1Local, fab1Peer := net.Pipe()
	defer fab0Local.Close()
	defer fab0Peer.Close()
	defer fab1Local.Close()
	defer fab1Peer.Close()

	sender.installConn(0, fab0Local)
	sender.installConn(1, fab1Local)
	// Mark both connections as already primed/synced so dropping fab0 leaves
	// a primed survivor fab1 that does NOT re-trigger OnPeerConnected.
	sender.outboundBulkAcked.Store(true)
	sender.needColdPrime.Store(false)
	reconnectCalls.Store(0)

	readOnePBAMsg := func(t *testing.T, conn net.Conn) []userspace.PBABlockSyncWire {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var hdr [syncHeaderSize]byte
		if _, err := conn.Read(hdr[:]); err != nil {
			t.Fatalf("read header: %v", err)
		}
		if hdr[4] != syncMsgPBABlockLease {
			t.Fatalf("msg type = %d, want syncMsgPBABlockLease (%d)", hdr[4], syncMsgPBABlockLease)
		}
		plen := binary.LittleEndian.Uint32(hdr[8:12])
		payload := make([]byte, plen)
		for off := 0; off < len(payload); {
			n, err := conn.Read(payload[off:])
			if err != nil {
				t.Fatalf("read payload: %v", err)
			}
			off += n
		}
		leases, _, _, ok := DecodePBABlockLeasePayloadMeta(payload)
		if !ok {
			t.Fatal("failed to decode PBA block lease payload")
		}
		return leases
	}

	nonEmpty := []userspace.PBABlockSyncWire{{
		PoolName:          "cgnat-ha",
		SubscriberIP:      "100.64.0.10",
		RoutingScope:      1,
		ExternalIP:        "203.0.113.10",
		PortLow:           1024,
		PortHigh:          1087,
		Generation:        1,
		RemainingActiveNS: 60_000_000_000,
		State:             1,
	}}

	// 1. Non-empty set delivered on fab0.
	errCh := make(chan error, 1)
	go func() { errCh <- sender.QueuePBABlockLeases(nonEmpty) }()
	gotNonEmpty := readOnePBAMsg(t, fab0Peer)
	if err := <-errCh; err != nil {
		t.Fatalf("initial non-empty QueuePBABlockLeases: %v", err)
	}
	if len(gotNonEmpty) != 1 || gotNonEmpty[0].SubscriberIP != "100.64.0.10" {
		t.Fatalf("initial delivered leases = %+v, want 1 lease", gotNonEmpty)
	}

	// 2. Break fab0 before the first empty withdrawal write.
	_ = fab0Peer.Close()
	if err := sender.QueuePBABlockLeases(nil); err == nil {
		t.Fatal("expected empty QueuePBABlockLeases on broken fab0 to fail")
	}
	if reconnectCalls.Load() != 0 {
		t.Fatalf("primed fab1 survivor unexpectedly triggered OnPeerConnected (%d calls)", reconnectCalls.Load())
	}
	if sender.getActiveConn() != fab1Local {
		t.Fatal("expected primed fab1 to remain installed as active connection after fab0 failure")
	}

	// 3. Subsequent retry delivers the empty withdrawal on surviving fab1.
	go func() { errCh <- sender.QueuePBABlockLeases(nil) }()
	gotEmpty := readOnePBAMsg(t, fab1Peer)
	if err := <-errCh; err != nil {
		t.Fatalf("retry empty QueuePBABlockLeases on survivor fab1: %v", err)
	}
	if len(gotEmpty) != 0 {
		t.Fatalf("retry delivered %d leases, want 0 (empty clear)", len(gotEmpty))
	}
}
