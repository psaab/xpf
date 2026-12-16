package cluster

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestPBASyncEpochSeededOnConstruction20340 pins the #20340 fix: pbaSyncEpoch
// must be seeded from MonotonicNanos in initGenState alongside bulkSendNext
// (#15182 rule) so a rebuilt sender SessionSync emits an epoch strictly above
// a prior sender's high-water when the receiver retains its peer incarnation.
//
// Fail-on-revert: removing s.pbaSyncEpoch.Store(seed) in initGenState makes
// the rebuilt sender emit epoch 1, which the receiver silently drops below its
// retained high-water (5000), failing both the seed assertion and delivery.
func TestPBASyncEpochSeededOnConstruction20340(t *testing.T) {
	const priorHighWater = uint64(5000)

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	if got := sender.pbaSyncEpoch.Load(); got <= priorHighWater {
		t.Fatalf("#20340: pbaSyncEpoch after construction = %d, want > %d", got, priorHighWater)
	}

	// Receiver retains an incarnation that already accepted epoch 5000.
	recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	initialLease := []userspace.PBABlockSyncWire{{
		PoolName:          "cgnat-v4",
		SubscriberIP:      "100.64.0.10",
		RoutingScope:      1,
		ExternalIP:        "203.0.113.10",
		PortLow:           1024,
		PortHigh:          1087,
		Generation:        1,
		RemainingActiveNS: 60_000_000_000,
		State:             1,
	}}
	oldChunks, err := EncodePBABlockLeaseChunks(initialLease, priorHighWater, pbaDefaultChunkBudget)
	if err != nil {
		t.Fatalf("EncodePBABlockLeaseChunks(prior): %v", err)
	}
	delivered := 0
	var lastDelivered []userspace.PBABlockSyncWire
	recv.OnPBABlockLeasesReceived = func(leases []userspace.PBABlockSyncWire) {
		delivered++
		lastDelivered = append([]userspace.PBABlockSyncWire(nil), leases...)
	}
	if !recv.handlePBABlockLease(nil, oldChunks[0]) {
		t.Fatal("receiver rejected initial epoch-5000 PBA lease set")
	}
	if delivered != 1 || recv.peerIncarnationState().pbaLastRxEpoch.Load() != priorHighWater {
		t.Fatalf("after initial set: delivered=%d highWater=%d, want 1/%d",
			delivered, recv.peerIncarnationState().pbaLastRxEpoch.Load(), priorHighWater)
	}

	// Drive the rebuilt sender's real QueuePBABlockLeases over net.Pipe.
	localConn, peerConn := net.Pipe()
	defer localConn.Close()
	defer peerConn.Close()

	sender.installConn(0, localConn)
	sender.peerSnaps.peerSnapshotProtocol.Store(userspace.MinProtocolPBABlockLease)

	rebuiltLease := []userspace.PBABlockSyncWire{{
		PoolName:          "cgnat-v4",
		SubscriberIP:      "100.64.0.20",
		RoutingScope:      2,
		ExternalIP:        "203.0.113.20",
		PortLow:           2048,
		PortHigh:          2111,
		Generation:        2,
		RemainingActiveNS: 120_000_000_000,
		State:             1,
	}}

	sendErrCh := make(chan error, 1)
	go func() {
		sendErrCh <- sender.QueuePBABlockLeases(rebuiltLease)
	}()

	_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [syncHeaderSize]byte
	if _, err := peerConn.Read(hdr[:]); err != nil {
		t.Fatalf("read sync frame header: %v", err)
	}
	if hdr[4] != syncMsgPBABlockLease {
		t.Fatalf("frame type = %d, want syncMsgPBABlockLease (%d)", hdr[4], syncMsgPBABlockLease)
	}
	plen := binary.LittleEndian.Uint32(hdr[8:12])
	payload := make([]byte, plen)
	for off := 0; off < len(payload); {
		n, err := peerConn.Read(payload[off:])
		if err != nil {
			t.Fatalf("read sync frame payload: %v", err)
		}
		off += n
	}
	if err := <-sendErrCh; err != nil {
		t.Fatalf("QueuePBABlockLeases: %v", err)
	}

	// Feed the rebuilt sender's frame into the SAME retained receiver incarnation.
	if !recv.handlePBABlockLease(nil, payload) {
		t.Fatal("receiver rejected rebuilt sender's PBA lease payload")
	}
	if delivered != 2 || len(lastDelivered) != 1 || lastDelivered[0].SubscriberIP != "100.64.0.20" {
		t.Fatalf("#20340: rebuilt sender's first PBA set was not delivered on retained incarnation: delivered=%d last=%+v",
			delivered, lastDelivered)
	}

	// Control: a genuinely stale epoch below high-water is still silently dropped.
	staleChunks, err := EncodePBABlockLeaseChunks(initialLease, priorHighWater-1, pbaDefaultChunkBudget)
	if err != nil {
		t.Fatalf("EncodePBABlockLeaseChunks(stale): %v", err)
	}
	if !recv.handlePBABlockLease(nil, staleChunks[0]) {
		t.Fatal("stale epoch should return true (silently dropped), not malformed")
	}
	if delivered != 2 {
		t.Fatalf("control: stale epoch %d unexpectedly fired callback (delivered=%d, want 2)",
			priorHighWater-1, delivered)
	}
}
