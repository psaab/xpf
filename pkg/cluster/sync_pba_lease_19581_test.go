package cluster

import (
	"encoding/binary"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestPBABlockLeaseCodecAndDispatch19581(t *testing.T) {
	in := []userspace.PBABlockSyncWire{
		{
			PoolName:            "cgnat-v4",
			SubscriberIP:        "100.64.0.10",
			RoutingScope:        7,
			ExternalIP:          "203.0.113.10",
			PortLow:             1024,
			PortHigh:            1087,
			Generation:          42,
			RemainingActiveNS:   300_000_000_000,
			RemainingHoldDownNS: 0,
			State:               1,
		},
		{
			PoolName:            "cgnat-v6",
			SubscriberIP:        "2001:db8:1::10",
			RoutingScope:        11,
			ExternalIP:          "2001:db8:2::10",
			PortLow:             2048,
			PortHigh:            2111,
			Generation:          99,
			RemainingActiveNS:   0,
			RemainingHoldDownNS: 120_000_000_000,
			State:               2,
		},
	}

	raw, err := EncodePBABlockLeasePayload(in)
	if err != nil {
		t.Fatalf("EncodePBABlockLeasePayload: %v", err)
	}
	got, ok := DecodePBABlockLeasePayload(raw)
	if !ok {
		t.Fatal("DecodePBABlockLeasePayload returned !ok")
	}
	if len(got) != len(in) {
		t.Fatalf("len=%d want %d", len(got), len(in))
	}
	for i := range in {
		if got[i] != in[i] {
			t.Fatalf("record %d mismatch: got=%+v want=%+v", i, got[i], in[i])
		}
	}

	// Skipped invalid entries must backpatch exact encoded count (Seat 2 #9).
	withInvalid := []userspace.PBABlockSyncWire{
		in[0],
		{PoolName: "bad", SubscriberIP: "not-an-ip", ExternalIP: "203.0.113.10"},
		in[1],
	}
	raw2, err := EncodePBABlockLeasePayload(withInvalid)
	if err != nil {
		t.Fatalf("EncodePBABlockLeasePayload(withInvalid): %v", err)
	}
	got2, ok := DecodePBABlockLeasePayload(raw2)
	if !ok || len(got2) != 2 {
		t.Fatalf("expected 2 valid records after skipping invalid entry: ok=%v len=%d", ok, len(got2))
	}

	// Chunking splits large sets strictly below budget (Seat 2 #9).
	chunks, err := EncodePBABlockLeaseChunks(in, 5, 110)
	if err != nil {
		t.Fatalf("EncodePBABlockLeaseChunks: %v", err)
	}
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(chunks))
	}
	var merged []userspace.PBABlockSyncWire
	for _, ch := range chunks {
		if len(ch) > 110 {
			t.Fatalf("chunk size %d exceeds budget 110", len(ch))
		}
		part, ep, _, ok := DecodePBABlockLeasePayloadMeta(ch)
		if !ok || ep != 5 {
			t.Fatalf("chunk decode failed: ok=%v ep=%d", ok, ep)
		}
		merged = append(merged, part...)
	}
	if len(merged) != 2 {
		t.Fatalf("merged chunk count = %d, want 2", len(merged))
	}

	// Empty full-set flush encodes cleanly so standby clears stale leases.
	emptyRaw, err := EncodePBABlockLeasePayload(nil)
	if err != nil {
		t.Fatalf("EncodePBABlockLeasePayload(nil): %v", err)
	}
	emptyGot, ok := DecodePBABlockLeasePayload(emptyRaw)
	if !ok || len(emptyGot) != 0 {
		t.Fatalf("empty full-set decode failed: ok=%v len=%d", ok, len(emptyGot))
	}

	// Crafted short payload claiming 131072 records MUST be rejected BEFORE
	// large slice allocation (Seat 2 #9 DoS guard).
	dosBuf := make([]byte, pbaHeaderLen)
	dosBuf[0] = pbaLeaseWireVersion
	binary.LittleEndian.PutUint32(dosBuf[10:14], maxPBALeaseRecords)
	if _, ok := DecodePBABlockLeasePayload(dosBuf); ok {
		t.Fatal("crafted short frame with huge count must fail decode")
	}

	// Truncated payload must fail closed.
	if _, ok := DecodePBABlockLeasePayload(raw[:len(raw)-3]); ok {
		t.Fatal("truncated payload unexpectedly decoded")
	}

	// Peer capability gate defaults to false until peer advertises v85+.
	s := &SessionSync{}
	if s.PeerSupportsPBABlockLease() {
		t.Fatal("fresh SessionSync must not claim PeerSupportsPBABlockLease")
	}

	var received []userspace.PBABlockSyncWire
	s.OnPBABlockLeasesReceived = func(leases []userspace.PBABlockSyncWire) {
		received = append(received, leases...)
	}
	if !s.handlePBABlockLease(nil, raw) {
		t.Fatal("handlePBABlockLease returned false on valid payload")
	}
	if len(received) != 2 {
		t.Fatalf("received %d leases, want 2", len(received))
	}

	// Seat 2 #8: multi-chunk reassembly MUST accumulate while ChunkMore is set
	// and fire OnPBABlockLeasesReceived ONCE on the final chunk with the full set.
	three := append(append([]userspace.PBABlockSyncWire(nil), in...), userspace.PBABlockSyncWire{
		PoolName:            "cgnat-v4",
		SubscriberIP:        "100.64.0.20",
		RoutingScope:        7,
		ExternalIP:          "203.0.113.11",
		PortLow:             1088,
		PortHigh:            1151,
		Generation:          43,
		RemainingActiveNS:   120_000_000_000,
		RemainingHoldDownNS: 0,
		State:               1,
	})
	multiChunks, err := EncodePBABlockLeaseChunks(three, 9, 110)
	if err != nil {
		t.Fatalf("EncodePBABlockLeaseChunks(3): %v", err)
	}
	if len(multiChunks) != 3 {
		t.Fatalf("expected 3 chunks, got %d", len(multiChunks))
	}
	callbacks := 0
	var reassembled []userspace.PBABlockSyncWire
	s.OnPBABlockLeasesReceived = func(leases []userspace.PBABlockSyncWire) {
		callbacks++
		reassembled = append([]userspace.PBABlockSyncWire(nil), leases...)
	}
	for i, ch := range multiChunks {
		if !s.handlePBABlockLease(nil, ch) {
			t.Fatalf("handlePBABlockLease chunk %d returned false", i)
		}
		if i < len(multiChunks)-1 && callbacks != 0 {
			t.Fatalf("callback fired prematurely on non-final chunk %d", i)
		}
	}
	if callbacks != 1 || len(reassembled) != 3 {
		t.Fatalf("multi-chunk reassembly: callbacks=%d len=%d want 1/3", callbacks, len(reassembled))
	}
	for i := range three {
		if reassembled[i] != three[i] {
			t.Fatalf("reassembled[%d] = %+v, want %+v", i, reassembled[i], three[i])
		}
	}
}
