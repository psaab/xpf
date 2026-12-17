package cluster

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/pcp"
)

func TestPCPLeaseSyncWireRoundTrip20010(t *testing.T) {
	t.Parallel()

	sample := []pcp.SyncLease{
		{
			Opcode:       pcp.OpMap,
			Proto:        17,
			VRF:          7,
			Rule:         "rs-cgnat/r-map",
			Pool:         "pool-v4",
			Nonce:        pcp.Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			External:     netip.MustParseAddrPort("198.51.100.10:41000"),
			Client:       netip.MustParseAddr("100.64.0.10"),
			RemainingSec: 3600,
			Epoch:        4242,
			Filters: []pcp.Filter{
				{PrefixLen: 24, RemoteIP: netip.MustParseAddr("203.0.113.0"), RemotePort: 443},
				{PrefixLen: 64, RemoteIP: netip.MustParseAddr("2001:db8:1::"), RemotePort: 0},
			},
		},
		{
			Opcode:       pcp.OpPeer,
			Proto:        6,
			VRF:          12,
			Rule:         "rs-cgnat/r-peer",
			Pool:         "pool-v6",
			Nonce:        pcp.Nonce{12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1},
			Internal:     netip.MustParseAddrPort("[2001:db8:10::5]:12345"),
			External:     netip.MustParseAddrPort("[2001:db8:20::9]:54321"),
			Remote:       netip.MustParseAddrPort("[2001:db8:30::8]:443"),
			Client:       netip.MustParseAddr("2001:db8:10::5"),
			RemainingSec: 900,
			Epoch:        4242,
		},
	}

	for _, tc := range []struct {
		name string
		msg  PCPLeaseSyncMsg
	}{
		{name: "upsert", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncUpsert, Epoch: 4242, Leases: sample[:1]}},
		{name: "delete", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncDelete, Epoch: 4243, Leases: sample[1:]}},
		{name: "snapshot", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: 4244, Leases: sample}},
		{name: "empty_snapshot", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: 4245, Leases: []pcp.SyncLease{}}},
		{name: "snapshot_chunk_legacy", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotChunk, Epoch: 4246, Leases: sample}},
		{name: "snapshot_chunk_meta", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotChunkMeta, Epoch: 4247, SnapshotID: 42, ChunkIndex: 0, ChunkTotal: 2, Leases: sample}},
		{name: "snapshot_request", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotRequest, Leases: []pcp.SyncLease{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := encodePCPLeaseSyncMsg(tc.msg)
			if err != nil {
				t.Fatalf("encodePCPLeaseSyncMsg: %v", err)
			}
			got, ok := decodePCPLeaseSyncMsg(raw)
			if !ok {
				t.Fatalf("decodePCPLeaseSyncMsg failed on %d bytes", len(raw))
			}
			if !reflect.DeepEqual(got, tc.msg) {
				t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", got, tc.msg)
			}
		})
	}
}

func TestPCPLeaseSyncDecodeRejectsMalformed20010(t *testing.T) {
	t.Parallel()

	valid, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:    PCPLeaseSyncUpsert,
		Epoch: 100,
		Leases: []pcp.SyncLease{{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			External:     netip.MustParseAddrPort("198.51.100.10:41000"),
			Client:       netip.MustParseAddr("100.64.0.10"),
			RemainingSec: 300,
			Epoch:        100,
		}},
	})
	if err != nil {
		t.Fatalf("encode valid fixture: %v", err)
	}

	badVer := append([]byte(nil), valid...)
	badVer[0] = 99
	badOp := append([]byte(nil), valid...)
	badOp[1] = 0
	badCount := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badCount[6:10], 50)
	trailing := append(append([]byte(nil), valid...), 0xaa)
	emptyUpsert, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncUpsert, Epoch: 100})
	if err != nil {
		t.Fatalf("encode empty upsert: %v", err)
	}
	emptyDelete, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncDelete, Epoch: 100})
	if err != nil {
		t.Fatalf("encode empty delete: %v", err)
	}
	badOpcode, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:    PCPLeaseSyncUpsert,
		Epoch: 100,
		Leases: []pcp.SyncLease{{
			Opcode:       pcp.OpAnnounce,
			Proto:        17,
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			External:     netip.MustParseAddrPort("198.51.100.10:41000"),
			RemainingSec: 300,
		}},
	})
	if err != nil {
		t.Fatalf("encode bad opcode: %v", err)
	}
	zeroLifeUpsert, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:    PCPLeaseSyncUpsert,
		Epoch: 100,
		Leases: []pcp.SyncLease{{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			External:     netip.MustParseAddrPort("198.51.100.10:41000"),
			RemainingSec: 0,
		}},
	})
	if err != nil {
		t.Fatalf("encode zero-life upsert: %v", err)
	}
	missingExtSnapshot, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:    PCPLeaseSyncSnapshot,
		Epoch: 100,
		Leases: []pcp.SyncLease{{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			RemainingSec: 300,
		}},
	})
	if err != nil {
		t.Fatalf("encode missing-ext snapshot: %v", err)
	}

	validChunk, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op:         PCPLeaseSyncSnapshotChunkMeta,
		Epoch:      100,
		SnapshotID: 7,
		ChunkIndex: 0,
		ChunkTotal: 2,
		Leases: []pcp.SyncLease{{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
			External:     netip.MustParseAddrPort("198.51.100.10:41000"),
			Client:       netip.MustParseAddr("100.64.0.10"),
			RemainingSec: 300,
			Epoch:        100,
		}},
	})
	if err != nil {
		t.Fatalf("encode valid chunk fixture: %v", err)
	}
	zeroSnapIDChunk := append([]byte(nil), validChunk...)
	binary.LittleEndian.PutUint64(zeroSnapIDChunk[10:18], 0)
	zeroTotalChunk := append([]byte(nil), validChunk...)
	binary.LittleEndian.PutUint32(zeroTotalChunk[22:26], 0)
	oobIndexChunk := append([]byte(nil), validChunk...)
	binary.LittleEndian.PutUint32(oobIndexChunk[18:22], 2)
	hugeTotalChunk := append([]byte(nil), validChunk...)
	binary.LittleEndian.PutUint32(hugeTotalChunk[22:26], maxPCPLeaseSnapshotChunks+1)
	emptyCountChunk := append([]byte(nil), validChunk[:pcpLeaseHeaderLen+pcpLeaseChunkMetaLen]...)
	binary.LittleEndian.PutUint32(emptyCountChunk[6:10], 0)
	validReq, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotRequest})
	if err != nil {
		t.Fatalf("encode valid snapshot request: %v", err)
	}
	reqNonZeroEpoch := append([]byte(nil), validReq...)
	binary.LittleEndian.PutUint32(reqNonZeroEpoch[2:6], 1)
	reqNonZeroCount := append([]byte(nil), validReq...)
	binary.LittleEndian.PutUint32(reqNonZeroCount[6:10], 1)
	reqTrailing := append(append([]byte(nil), validReq...), 0x55)

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short_header", valid[:pcpLeaseHeaderLen-1]},
		{"bad_version", badVer},
		{"bad_op", badOp},
		{"inflated_count", badCount},
		{"truncated_body", valid[:len(valid)-3]},
		{"trailing_bytes", trailing},
		{"empty_upsert", emptyUpsert},
		{"empty_delete", emptyDelete},
		{"bad_opcode", badOpcode},
		{"zero_life_upsert", zeroLifeUpsert},
		{"missing_ext_snapshot", missingExtSnapshot},
		{"short_chunk_meta", validChunk[:pcpLeaseHeaderLen+pcpLeaseChunkMetaLen-1]},
		{"chunk_zero_snapshot_id", zeroSnapIDChunk},
		{"chunk_zero_total", zeroTotalChunk},
		{"chunk_index_oob", oobIndexChunk},
		{"chunk_total_exceeds_cap", hugeTotalChunk},
		{"chunk_empty_count", emptyCountChunk},
		{"snapshot_req_nonzero_epoch", reqNonZeroEpoch},
		{"snapshot_req_nonzero_count", reqNonZeroCount},
		{"snapshot_req_trailing", reqTrailing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := decodePCPLeaseSyncMsg(tc.data); ok {
				t.Fatalf("decodePCPLeaseSyncMsg accepted malformed case %q", tc.name)
			}
		})
	}
}

func TestPCPLeaseSyncHandleMessageOrderingAndLivePipe20010(t *testing.T) {
	t.Parallel()

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)

	var got []PCPLeaseSyncMsg
	recv.OnPCPLeaseSync = func(msg PCPLeaseSyncMsg) {
		got = append(got, msg)
	}

	lease := pcp.SyncLease{
		Opcode:       pcp.OpMap,
		Proto:        17,
		VRF:          0,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        pcp.Nonce{9, 8, 7, 6},
		Internal:     netip.MustParseAddrPort("100.64.0.10:5060"),
		External:     netip.MustParseAddrPort("198.51.100.10:41000"),
		Client:       netip.MustParseAddr("100.64.0.10"),
		RemainingSec: 600,
		Epoch:        777,
	}

	// Unsequenced payload must be rejected.
	raw, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncUpsert, Epoch: 777, Leases: []pcp.SyncLease{lease}})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if recv.handleMessage(nil, syncMsgPCPLeaseSync, raw) {
		t.Fatal("handleMessage accepted unsequenced syncMsgPCPLeaseSync")
	}

	// #16041: receiver with nil OnPCPLeaseSync must return false (no liveness credit).
	unhooked := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	if unhooked.handleMessage(nil, syncMsgPCPLeaseSync, appendFullSetSeq(raw, 7, 1)) {
		t.Fatal("handleMessage returned true with nil OnPCPLeaseSync")
	}

	// Drive real QueuePCPLeaseUpsert -> QueuePCPLeaseDelete -> QueuePCPLeaseSnapshot over net.Pipe.
	localConn, peerConn := net.Pipe()
	defer localConn.Close()
	defer peerConn.Close()
	sender.installConn(0, localConn)

	// Capability gate: must withhold before peer capabilities advertise capFlag2PCPLeaseSync.
	if sender.QueuePCPLeaseUpsert(lease) {
		t.Fatal("QueuePCPLeaseUpsert must withhold before peer capabilities are learned")
	}
	sender.peerSnaps.peerSnapshotProtocol.Store(1)
	if sender.QueuePCPLeaseUpsert(lease) {
		t.Fatal("QueuePCPLeaseUpsert must withhold when capFlag2PCPLeaseSync is absent")
	}
	sender.storePeerCapabilityFlags2(uint32(capFlag2PCPLeaseSync))
	if !sender.PCPLeaseSyncCapable() {
		t.Fatal("PCPLeaseSyncCapable() = false after storing capFlag2PCPLeaseSync")
	}

	readFrame := func() (uint8, []byte) {
		t.Helper()
		_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var hdr [syncHeaderSize]byte
		if _, err := io.ReadFull(peerConn, hdr[:]); err != nil {
			t.Fatalf("read frame header: %v", err)
		}
		plen := binary.LittleEndian.Uint32(hdr[8:12])
		payload := make([]byte, plen)
		if _, err := io.ReadFull(peerConn, payload); err != nil {
			t.Fatalf("read frame payload: %v", err)
		}
		return hdr[4], payload
	}

	done := make(chan bool, 1)
	go func() {
		ok1 := sender.QueuePCPLeaseUpsert(lease)
		ok2 := sender.QueuePCPLeaseDelete(lease)
		ok3 := sender.QueuePCPLeaseSnapshot(888, []pcp.SyncLease{lease})
		done <- (ok1 && ok2 && ok3)
	}()

	var payloads [][]byte
	for i := 0; i < 3; i++ {
		mt, pl := readFrame()
		if mt != syncMsgPCPLeaseSync {
			t.Fatalf("frame[%d] type = %d, want %d", i, mt, syncMsgPCPLeaseSync)
		}
		payloads = append(payloads, pl)
	}
	if !<-done {
		t.Fatal("sender QueuePCPLease* returned false")
	}

	for i, pl := range payloads {
		if !recv.handleMessage(nil, syncMsgPCPLeaseSync, pl) {
			t.Fatalf("receiver rejected valid frame[%d]", i)
		}
	}
	// Replaying an already-accepted sequence number must be rejected.
	if recv.handleMessage(nil, syncMsgPCPLeaseSync, payloads[2]) {
		t.Fatal("receiver accepted replayed sequence number")
	}

	if len(got) != 3 {
		t.Fatalf("received %d PCP sync messages, want 3", len(got))
	}
	if got[0].Op != PCPLeaseSyncUpsert || got[1].Op != PCPLeaseSyncDelete || got[2].Op != PCPLeaseSyncSnapshot {
		t.Fatalf("unexpected op sequence: %d, %d, %d", got[0].Op, got[1].Op, got[2].Op)
	}
	if got[2].Epoch != 888 || len(got[2].Leases) != 1 || got[2].Leases[0].External != lease.External {
		t.Fatalf("snapshot message mismatch: %+v", got[2])
	}
}

func TestPCPLeaseSyncChunkedSnapshotMetadataAndRecvEpoch20645(t *testing.T) {
	t.Parallel()

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)

	var got []PCPLeaseSyncMsg
	recv.OnPCPLeaseSync = func(msg PCPLeaseSyncMsg) {
		got = append(got, msg)
	}

	localConn, peerConn := net.Pipe()
	defer localConn.Close()
	defer peerConn.Close()
	sender.installConn(0, localConn)
	sender.peerSnaps.peerSnapshotProtocol.Store(1)
	sender.storePeerCapabilityFlags2(uint32(capFlag2PCPLeaseSync))
	sender.storePeerCapabilityFlags3(uint32(capFlag3PCPLeaseSnapshotChunkMeta))

	const totalLeases = 4097
	leases := make([]pcp.SyncLease, totalLeases)
	for i := 0; i < totalLeases; i++ {
		leases[i] = pcp.SyncLease{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Rule:         "rs1/r1",
			Pool:         "cgnat",
			Nonce:        pcp.Nonce{byte(i >> 8), byte(i)},
			Internal:     netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}), uint16(1000+(i%50000))),
			External:     netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte((i % 200) + 1)}), uint16(10000+(i%50000))),
			Client:       netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
			RemainingSec: 600,
			Epoch:        9001,
		}
	}

	readFrame := func() (uint8, []byte) {
		t.Helper()
		_ = peerConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var hdr [syncHeaderSize]byte
		if _, err := io.ReadFull(peerConn, hdr[:]); err != nil {
			t.Fatalf("read frame header: %v", err)
		}
		plen := binary.LittleEndian.Uint32(hdr[8:12])
		payload := make([]byte, plen)
		if _, err := io.ReadFull(peerConn, payload); err != nil {
			t.Fatalf("read frame payload: %v", err)
		}
		return hdr[4], payload
	}

	done := make(chan bool, 1)
	go func() {
		done <- sender.QueuePCPLeaseSnapshot(9001, leases)
	}()

	var payloads [][]byte
	for i := 0; i < 2; i++ {
		mt, pl := readFrame()
		if mt != syncMsgPCPLeaseSync {
			t.Fatalf("frame[%d] type = %d, want %d", i, mt, syncMsgPCPLeaseSync)
		}
		payloads = append(payloads, pl)
	}
	if !<-done {
		t.Fatal("QueuePCPLeaseSnapshot(4097) returned false")
	}

	for i, pl := range payloads {
		if !recv.handleMessage(nil, syncMsgPCPLeaseSync, pl) {
			t.Fatalf("receiver rejected chunk[%d]", i)
		}
	}
	if len(got) != 2 {
		t.Fatalf("received %d chunk messages, want 2", len(got))
	}
	if got[0].Op != PCPLeaseSyncSnapshotChunkMeta || got[1].Op != PCPLeaseSyncSnapshotChunkMeta {
		t.Fatalf("ops = (%d, %d), want SnapshotChunkMeta", got[0].Op, got[1].Op)
	}
	if got[0].SnapshotID == 0 || got[0].SnapshotID != got[1].SnapshotID {
		t.Fatalf("snapshot IDs = (%d, %d), want matching non-zero", got[0].SnapshotID, got[1].SnapshotID)
	}
	if got[0].ChunkIndex != 0 || got[0].ChunkTotal != 2 || len(got[0].Leases) != 4096 {
		t.Fatalf("chunk 0 metadata = idx=%d total=%d len=%d, want 0/2/4096",
			got[0].ChunkIndex, got[0].ChunkTotal, len(got[0].Leases))
	}
	if got[1].ChunkIndex != 1 || got[1].ChunkTotal != 2 || len(got[1].Leases) != 1 {
		t.Fatalf("chunk 1 metadata = idx=%d total=%d len=%d, want 1/2/1",
			got[1].ChunkIndex, got[1].ChunkTotal, len(got[1].Leases))
	}
	epochBefore := got[1].RecvEpoch

	// Re-prime / disconnect bumps RecvEpoch so receiver can fence cross-disconnect chunks.
	recv.resetRecvGen()
	rawSmall, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshot, Epoch: 9002, Leases: leases[:1]})
	if err != nil {
		t.Fatalf("encode small snapshot: %v", err)
	}
	if !recv.handleMessage(nil, syncMsgPCPLeaseSync, appendFullSetSeq(rawSmall, 99, 1)) {
		t.Fatal("receiver rejected snapshot after resetRecvGen")
	}
	if got[2].RecvEpoch <= epochBefore {
		t.Fatalf("RecvEpoch did not advance after resetRecvGen: before=%d after=%d", epochBefore, got[2].RecvEpoch)
	}

	// Rolling-upgrade fallback: peer advertising capFlag2PCPLeaseSync WITHOUT
	// capFlag3PCPLeaseSnapshotChunkMeta receives legacy op=4 (no metadata).
	sender.storePeerCapabilityFlags3(0)
	var legacyGot []PCPLeaseSyncMsg
	recvLegacy := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	recvLegacy.OnPCPLeaseSync = func(msg PCPLeaseSyncMsg) {
		legacyGot = append(legacyGot, msg)
	}
	doneLegacy := make(chan bool, 1)
	go func() {
		doneLegacy <- sender.QueuePCPLeaseSnapshot(9003, leases)
	}()
	for i := 0; i < 2; i++ {
		mt, pl := readFrame()
		if mt != syncMsgPCPLeaseSync {
			t.Fatalf("legacy frame[%d] type = %d, want %d", i, mt, syncMsgPCPLeaseSync)
		}
		if !recvLegacy.handleMessage(nil, syncMsgPCPLeaseSync, pl) {
			t.Fatalf("legacy receiver rejected chunk[%d]", i)
		}
	}
	if !<-doneLegacy {
		t.Fatal("QueuePCPLeaseSnapshot(4097) legacy fallback returned false")
	}
	if len(legacyGot) != 2 || legacyGot[0].Op != PCPLeaseSyncSnapshotChunk || legacyGot[1].Op != PCPLeaseSyncSnapshotChunk {
		t.Fatalf("legacy fallback ops = %+v, want 2 legacy PCPLeaseSyncSnapshotChunk (op 4) frames", legacyGot)
	}
	if legacyGot[0].SnapshotID != 0 || legacyGot[0].ChunkTotal != 0 {
		t.Fatalf("legacy fallback chunk carried metadata: id=%d total=%d", legacyGot[0].SnapshotID, legacyGot[0].ChunkTotal)
	}
}

func TestPCPLeaseSyncSnapshotRequestCapabilityAndLegacyCompat20628(t *testing.T) {
	t.Parallel()

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	recv := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)

	var got []PCPLeaseSyncMsg
	recv.OnPCPLeaseSync = func(msg PCPLeaseSyncMsg) {
		got = append(got, msg)
	}

	localConn, peerConn := net.Pipe()
	defer localConn.Close()
	defer peerConn.Close()
	sender.installConn(0, localConn)

	// 1. Withhold before capabilities learned.
	if sender.QueuePCPLeaseSnapshotRequest() {
		t.Fatal("QueuePCPLeaseSnapshotRequest must withhold before capabilities are learned")
	}

	// 2. Rolling-upgrade compat: withhold against pre-#20628 peers advertising
	// capFlag2PCPLeaseSync (and even #20645 capFlag3PCPLeaseSnapshotChunkMeta)
	// without capFlag3PCPLeaseSnapshotRequest.
	sender.peerSnaps.peerSnapshotProtocol.Store(1)
	sender.storePeerCapabilityFlags2(uint32(capFlag2PCPLeaseSync))
	sender.storePeerCapabilityFlags3(uint32(capFlag3PCPLeaseSnapshotChunkMeta))
	if sender.PCPLeaseSnapshotRequestCapable() {
		t.Fatal("PCPLeaseSnapshotRequestCapable = true without capFlag3PCPLeaseSnapshotRequest")
	}
	if sender.QueuePCPLeaseSnapshotRequest() {
		t.Fatal("QueuePCPLeaseSnapshotRequest must withhold for pre-#20628 peer")
	}
	if drops := sender.stats.MalformedRecordsDropped.Load(); drops != 0 {
		t.Fatalf("MalformedRecordsDropped = %d after legacy withhold, want 0", drops)
	}

	// 3. Encoder rejects non-empty or non-zero-epoch snapshot request.
	if _, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotRequest, Epoch: 7}); err == nil {
		t.Fatal("encodePCPLeaseSyncMsg accepted non-zero epoch on snapshot request")
	}
	if _, err := encodePCPLeaseSyncMsg(PCPLeaseSyncMsg{
		Op: PCPLeaseSyncSnapshotRequest,
		Leases: []pcp.SyncLease{{
			Opcode:   pcp.OpMap,
			Proto:    17,
			Internal: netip.MustParseAddrPort("100.64.0.10:5060"),
		}},
	}); err == nil {
		t.Fatal("encodePCPLeaseSyncMsg accepted leases on snapshot request")
	}

	// 4. Capable peer sends op=6 over live pipe; receiver accepts, rejects
	// replay, and withholds #16041 liveness credit when OnPCPLeaseSync is nil.
	sender.storePeerCapabilityFlags3(uint32(capFlag3PCPLeaseSnapshotChunkMeta | capFlag3PCPLeaseSnapshotRequest))
	if !sender.PCPLeaseSnapshotRequestCapable() {
		t.Fatal("PCPLeaseSnapshotRequestCapable = false after storing capFlag3PCPLeaseSnapshotRequest")
	}

	done := make(chan bool, 1)
	go func() {
		done <- sender.QueuePCPLeaseSnapshotRequest()
	}()

	_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [syncHeaderSize]byte
	if _, err := io.ReadFull(peerConn, hdr[:]); err != nil {
		t.Fatalf("read snapshot request header: %v", err)
	}
	if hdr[4] != syncMsgPCPLeaseSync {
		t.Fatalf("frame type = %d, want %d", hdr[4], syncMsgPCPLeaseSync)
	}
	plen := binary.LittleEndian.Uint32(hdr[8:12])
	payload := make([]byte, plen)
	if _, err := io.ReadFull(peerConn, payload); err != nil {
		t.Fatalf("read snapshot request payload: %v", err)
	}
	if !<-done {
		t.Fatal("QueuePCPLeaseSnapshotRequest returned false for capable peer")
	}

	unhooked := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	if unhooked.handleMessage(nil, syncMsgPCPLeaseSync, payload) {
		t.Fatal("handleMessage returned true for snapshot request with nil OnPCPLeaseSync")
	}
	if !recv.handleMessage(nil, syncMsgPCPLeaseSync, payload) {
		t.Fatal("receiver rejected valid PCPLeaseSyncSnapshotRequest")
	}
	if recv.handleMessage(nil, syncMsgPCPLeaseSync, payload) {
		t.Fatal("receiver accepted replayed PCPLeaseSyncSnapshotRequest")
	}
	if len(got) != 1 || got[0].Op != PCPLeaseSyncSnapshotRequest || got[0].Epoch != 0 || len(got[0].Leases) != 0 {
		t.Fatalf("received snapshot request = %+v, want 1 empty op=6 frame", got)
	}
}
