package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestRethNeighborSnapshotWireRoundTrip18621(t *testing.T) {
	t.Parallel()

	want := RethNeighborSnapshot{
		OwnerRGIDs: []int{1, 2},
		Entries: []SyncedRethNeighbor{
			{
				RethName: "reth0",
				Unit:     0,
				VlanID:   0,
				RGID:     1,
				Family:   4,
				IP:       net.IPv4(10, 0, 61, 102).To4(),
				MAC:      net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			},
			{
				RethName: "reth1",
				Unit:     100,
				VlanID:   100,
				RGID:     2,
				Family:   6,
				IP:       net.ParseIP("2001:559:8585:ef00::102").To16(),
				MAC:      net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
			},
		},
	}

	raw, err := encodeRethNeighborSnapshot(want)
	if err != nil {
		t.Fatalf("encodeRethNeighborSnapshot: %v", err)
	}
	got, ok := decodeRethNeighborSnapshot(raw)
	if !ok {
		t.Fatalf("decodeRethNeighborSnapshot rejected valid payload")
	}
	if len(got.OwnerRGIDs) != len(want.OwnerRGIDs) {
		t.Fatalf("OwnerRGIDs = %v, want %v", got.OwnerRGIDs, want.OwnerRGIDs)
	}
	for i := range want.OwnerRGIDs {
		if got.OwnerRGIDs[i] != want.OwnerRGIDs[i] {
			t.Fatalf("OwnerRGIDs[%d] = %d, want %d", i, got.OwnerRGIDs[i], want.OwnerRGIDs[i])
		}
	}
	if len(got.Entries) != len(want.Entries) {
		t.Fatalf("Entries len = %d, want %d", len(got.Entries), len(want.Entries))
	}
	for i := range want.Entries {
		g, w := got.Entries[i], want.Entries[i]
		if g.RethName != w.RethName || g.Unit != w.Unit || g.VlanID != w.VlanID ||
			g.RGID != w.RGID || g.Family != w.Family || !bytes.Equal(g.IP, w.IP) || !bytes.Equal(g.MAC, w.MAC) {
			t.Fatalf("entry[%d] = %+v, want %+v", i, g, w)
		}
	}

	// #2170 growable discipline: trailing extension bytes after the last entry
	// must be tolerated without corrupting decoded entries.
	extended := append(append([]byte(nil), raw...), 0xde, 0xad, 0xbe, 0xef)
	gotExt, ok := decodeRethNeighborSnapshot(extended)
	if !ok || len(gotExt.Entries) != len(want.Entries) {
		t.Fatalf("decodeRethNeighborSnapshot failed with trailing extension bytes: ok=%v len=%d", ok, len(gotExt.Entries))
	}
}

func TestRethNeighborSnapshotValidationRejections18621(t *testing.T) {
	t.Parallel()

	goodMAC := net.HardwareAddr{0x02, 0x01, 0x02, 0x03, 0x04, 0x05}
	goodV4 := net.IPv4(10, 0, 1, 2).To4()
	goodV6 := net.ParseIP("2001:db8::2").To16()

	badCases := []struct {
		name string
		snap RethNeighborSnapshot
	}{
		{
			name: "multicast MAC",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 4, IP: goodV4,
					MAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01},
				}},
			},
		},
		{
			name: "zero MAC",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 4, IP: goodV4,
					MAC: net.HardwareAddr{0, 0, 0, 0, 0, 0},
				}},
			},
		},
		{
			name: "family mismatch v4 with v6 ip",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 4, IP: goodV6, MAC: goodMAC,
				}},
			},
		},
		{
			name: "family mismatch v6 with v4 ip",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 6, IP: goodV4, MAC: goodMAC,
				}},
			},
		},
		{
			name: "limited broadcast v4",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 4, IP: net.IPv4(255, 255, 255, 255).To4(), MAC: goodMAC,
				}},
			},
		},
		{
			name: "multicast v6",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 1, Family: 6, IP: net.ParseIP("ff02::1"), MAC: goodMAC,
				}},
			},
		},
		{
			name: "rg zero",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", RGID: 0, Family: 4, IP: goodV4, MAC: goodMAC,
				}},
			},
		},
		{
			name: "vlan over 4094",
			snap: RethNeighborSnapshot{
				OwnerRGIDs: []int{1},
				Entries: []SyncedRethNeighbor{{
					RethName: "reth0", VlanID: 4095, RGID: 1, Family: 4, IP: goodV4, MAC: goodMAC,
				}},
			},
		},
		{
			name: "over cap entries",
			snap: func() RethNeighborSnapshot {
				entries := make([]SyncedRethNeighbor, MaxSyncedRethNeighbors+1)
				for i := range entries {
					entries[i] = SyncedRethNeighbor{
						RethName: "reth0", RGID: 1, Family: 4,
						IP:  net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)|1).To4(),
						MAC: goodMAC,
					}
				}
				return RethNeighborSnapshot{OwnerRGIDs: []int{1}, Entries: entries}
			}(),
		},
	}

	for _, tc := range badCases {
		if _, err := encodeRethNeighborSnapshot(tc.snap); err == nil {
			t.Errorf("%s: encodeRethNeighborSnapshot unexpectedly succeeded", tc.name)
		}
	}

	// Valid wire payload truncated at every single byte offset must be rejected.
	validRaw, err := encodeRethNeighborSnapshot(RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []SyncedRethNeighbor{{
			RethName: "reth0", Unit: 10, VlanID: 10, RGID: 1, Family: 4, IP: goodV4, MAC: goodMAC,
		}},
	})
	if err != nil {
		t.Fatalf("encode valid: %v", err)
	}
	for cut := 0; cut < len(validRaw); cut++ {
		if _, ok := decodeRethNeighborSnapshot(validRaw[:cut]); ok {
			t.Fatalf("decodeRethNeighborSnapshot accepted truncated payload at cut=%d/%d", cut, len(validRaw))
		}
	}

	// Mutated wire fields rejected by decoder pass 1.
	badVer := append([]byte(nil), validRaw...)
	badVer[0] = 99
	if _, ok := decodeRethNeighborSnapshot(badVer); ok {
		t.Fatal("decoder accepted unknown wire version")
	}

	overCap := append([]byte(nil), validRaw...)
	binary.LittleEndian.PutUint32(overCap[4:8], MaxSyncedRethNeighbors+1)
	if _, ok := decodeRethNeighborSnapshot(overCap); ok {
		t.Fatal("decoder accepted over-cap entryCount")
	}

	// Flip MAC byte 0 bit 0 (multicast) on the wire.
	mcastMAC := append([]byte(nil), validRaw...)
	mcastMAC[len(mcastMAC)-6] |= 0x01
	if _, ok := decodeRethNeighborSnapshot(mcastMAC); ok {
		t.Fatal("decoder accepted multicast MAC on wire")
	}

	// Zero MAC on the wire.
	zeroMAC := append([]byte(nil), validRaw...)
	for i := len(zeroMAC) - 6; i < len(zeroMAC); i++ {
		zeroMAC[i] = 0
	}
	if _, ok := decodeRethNeighborSnapshot(zeroMAC); ok {
		t.Fatal("decoder accepted zero MAC on wire")
	}

	// Finding 5: IPv4-mapped IPv6 (::ffff:10.0.61.50) must be rejected on both
	// encode and raw wire decode.
	v6Mapped := net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 61, 50}
	if _, err := encodeRethNeighborSnapshot(RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []SyncedRethNeighbor{{
			RethName: "reth0", RGID: 1, Family: 6, IP: v6Mapped, MAC: goodMAC,
		}},
	}); err == nil {
		t.Fatal("encoder accepted IPv4-mapped IPv6 address")
	}
	validV6Raw, err := encodeRethNeighborSnapshot(RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []SyncedRethNeighbor{{
			RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 6, IP: goodV6, MAC: goodMAC,
		}},
	})
	if err != nil {
		t.Fatalf("encode valid v6: %v", err)
	}
	badV6MappedWire := append([]byte(nil), validV6Raw...)
	// Replace the 16-byte IP right before the trailing 6-byte MAC.
	copy(badV6MappedWire[len(badV6MappedWire)-6-16:len(badV6MappedWire)-6], v6Mapped)
	if _, ok := decodeRethNeighborSnapshot(badV6MappedWire); ok {
		t.Fatal("decoder accepted IPv4-mapped IPv6 address on wire")
	}
}

func TestRethNeighborSyncSequenceOrderingAndCapabilityGate18621(t *testing.T) {
	t.Parallel()

	sender := NewSessionSync(":0", "10.0.0.2:4785", nil)
	receiver := NewSessionSync(":0", "10.0.0.1:4785", nil)

	snap1 := RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []SyncedRethNeighbor{{
			RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4,
			IP:  net.IPv4(10, 0, 61, 10).To4(),
			MAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		}},
	}
	snap2 := RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []SyncedRethNeighbor{{
			RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4,
			IP:  net.IPv4(10, 0, 61, 11).To4(),
			MAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		}},
	}

	// Capability gate: unlearned or incapable peer withholds QueueRethNeighbors.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sender.mu.Lock()
	sender.conn0 = c1
	sender.mu.Unlock()

	if sender.QueueRethNeighbors(snap1) {
		t.Fatal("QueueRethNeighbors must withhold before peer capabilities are learned")
	}
	sender.peerSnaps.peerSnapshotProtocol.Store(1)
	if sender.QueueRethNeighbors(snap1) {
		t.Fatal("QueueRethNeighbors must withhold when capFlag2RethNeighborSync is absent")
	}

	// Wire receiver loop on c2 and advertise capability on sender.
	receivedCh := make(chan RethNeighborSnapshot, 4)
	receiver.OnRethNeighborsReceived = func(snap RethNeighborSnapshot) {
		receivedCh <- snap
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go receiver.receiveLoop(ctx, c2)

	sender.storePeerCapabilityFlags2(uint32(capFlag2RethNeighborSync))
	if !sender.RethNeighborSyncCapable() {
		t.Fatal("RethNeighborSyncCapable() = false after storing capFlag2RethNeighborSync")
	}
	if !sender.QueueRethNeighbors(snap1) {
		t.Fatal("QueueRethNeighbors failed after peer advertised capability")
	}
	select {
	case got := <-receivedCh:
		if len(got.Entries) != 1 || !got.Entries[0].IP.Equal(snap1.Entries[0].IP) {
			t.Fatalf("received snapshot = %+v, want %+v", got, snap1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer RETH neighbor snapshot")
	}

	// Sequence ordering guard: seq 5 admitted, stale seq 4 dropped, malformed
	// seq 6 dropped without consuming seq 6, then valid seq 6 admitted.
	var delivered []RethNeighborSnapshot
	rec2 := NewSessionSync(":0", "10.0.0.1:4785", nil)
	rec2.OnRethNeighborsReceived = func(snap RethNeighborSnapshot) {
		delivered = append(delivered, snap)
	}
	b1, err := encodeRethNeighborSnapshot(snap1)
	if err != nil {
		t.Fatalf("encode snap1: %v", err)
	}
	b2, err := encodeRethNeighborSnapshot(snap2)
	if err != nil {
		t.Fatalf("encode snap2: %v", err)
	}
	// Finding 4: unsequenced type-54 frames (no trailer or zero incarnation/seq)
	// must be rejected up front and counted as malformed.
	malformedBefore := rec2.stats.MalformedRecordsDropped.Load()
	if rec2.handleMessage(nil, syncMsgRethNeighbors, b1) {
		t.Fatal("unsequenced bare type-54 frame must be rejected")
	}
	if rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b1, 0, 1)) {
		t.Fatal("type-54 frame with incarnation=0 must be rejected")
	}
	if rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b1, 500, 0)) {
		t.Fatal("type-54 frame with seq=0 must be rejected")
	}
	if got := rec2.stats.MalformedRecordsDropped.Load() - malformedBefore; got != 3 {
		t.Fatalf("MalformedRecordsDropped delta = %d, want 3", got)
	}
	if !rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b1, 500, 5)) {
		t.Fatal("seq 5 must be accepted")
	}
	if rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b2, 500, 4)) {
		t.Fatal("stale seq 4 must be rejected")
	}
	if rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq([]byte{0xff, 0x00}, 500, 6)) {
		t.Fatal("malformed seq 6 must be rejected")
	}
	if !rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b2, 500, 6)) {
		t.Fatal("valid seq 6 after malformed seq 6 must be accepted")
	}
	if len(delivered) != 2 {
		t.Fatalf("delivered count = %d, want 2", len(delivered))
	}
	// After resetRecvGen (peer reboot), lower incarnation 100 seq 1 is accepted.
	if rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b1, 100, 1)) {
		t.Fatal("lower incarnation before resetRecvGen must be rejected")
	}
	rec2.resetRecvGen()
	if !rec2.handleMessage(nil, syncMsgRethNeighbors, appendFullSetSeq(b1, 100, 1)) {
		t.Fatal("lower incarnation after resetRecvGen must be accepted")
	}
}
