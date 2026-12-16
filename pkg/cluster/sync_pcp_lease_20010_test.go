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
		{name: "snapshot_chunk", msg: PCPLeaseSyncMsg{Op: PCPLeaseSyncSnapshotChunk, Epoch: 4246, Leases: sample}},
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
