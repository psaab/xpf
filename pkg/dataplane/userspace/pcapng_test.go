package userspace

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestPCAPNGStreamWriterValidBlocksAndMixedLinkTypes(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGStreamWriter(&buf, 2048)

	pkt1 := CapturePacketWire{
		TsSec:     1700000000,
		TsNsec:    123456789,
		Ifindex:   5,
		Interface: "ge-0/0/0",
		QueueID:   1,
		Direction: "rx",
		LinkType:  LinkTypeEthernet,
		OrigLen:   128,
		DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 64)),
	}
	pkt2 := CapturePacketWire{
		TsSec:     1700000001,
		TsNsec:    500000000,
		Ifindex:   9,
		Interface: "gr-0/0/0.0",
		QueueID:   0,
		Direction: "tunnel-in",
		LinkType:  LinkTypeRaw,
		OrigLen:   80,
		DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0x45}, 40)),
	}

	if err := w.WritePacket(pkt1); err != nil {
		t.Fatalf("WritePacket(pkt1): %v", err)
	}
	if err := w.WritePacket(pkt2); err != nil {
		t.Fatalf("WritePacket(pkt2): %v", err)
	}

	raw := buf.Bytes()
	var blockTypes []uint32
	for off := 0; off < len(raw); {
		if off+12 > len(raw) {
			t.Fatalf("truncated block header at %d", off)
		}
		btype := binary.LittleEndian.Uint32(raw[off : off+4])
		blen := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if blen < 12 || blen%4 != 0 || off+blen > len(raw) {
			t.Fatalf("invalid block length %d at %d (total=%d)", blen, off, len(raw))
		}
		trailer := int(binary.LittleEndian.Uint32(raw[off+blen-4 : off+blen]))
		if blen != trailer {
			t.Fatalf("mismatched block trailer: lead=%d trail=%d", blen, trailer)
		}
		blockTypes = append(blockTypes, btype)
		off += blen
	}
	want := []uint32{pcapngBlockSHB, pcapngBlockIDB, pcapngBlockEPB, pcapngBlockIDB, pcapngBlockEPB}
	if len(blockTypes) != len(want) {
		t.Fatalf("block types = %#x, want %#x", blockTypes, want)
	}
	for i := range want {
		if blockTypes[i] != want[i] {
			t.Fatalf("block[%d] = %#x, want %#x", i, blockTypes[i], want[i])
		}
	}
	if !bytes.Contains(raw, []byte("iface=ge-0/0/0 dir=rx queue=1")) {
		t.Fatalf("missing rx comment in PCAPNG output")
	}
	if !bytes.Contains(raw, []byte("iface=gr-0/0/0.0 dir=tunnel-in queue=0")) {
		t.Fatalf("missing tunnel-in comment in PCAPNG output")
	}
}

func TestPCAPStreamWriterNanoHeaderAndRecord(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPStreamWriter(&buf, 2048, uint32(LinkTypeEthernet))
	pkt := CapturePacketWire{
		TsSec:   1700000000,
		TsNsec:  42,
		OrigLen: 64,
		DataHex: hex.EncodeToString(bytes.Repeat([]byte{0x11}, 64)),
	}
	if err := w.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	raw := buf.Bytes()
	if got := binary.LittleEndian.Uint32(raw[0:4]); got != pcapNanoMagic {
		t.Fatalf("pcap magic = %#x, want %#x", got, pcapNanoMagic)
	}
	if len(raw) != 24+16+64 {
		t.Fatalf("pcap length = %d, want %d", len(raw), 24+16+64)
	}
}

func TestPCAPNGInitialIDBAndDirectionLinkType(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGStreamWriter(&buf, 256)
	if err := w.WriteInterface(LinkTypeEthernet, "ge-0/0/0"); err != nil {
		t.Fatalf("WriteInterface: %v", err)
	}
	// 0-packet capture must still contain SHB + IDB.
	if !bytes.Contains(buf.Bytes(), []byte("ge-0/0/0")) {
		t.Fatalf("expected initial IDB interface name in 0-packet PCAPNG")
	}
	// Subsequent packet on same name/linktype reuses IDB 0 instead of emitting duplicate IDB.
	if err := w.WritePacket(CapturePacketWire{
		TsSec:     1700000000,
		TsNsec:    1,
		Ifindex:   5,
		Interface: "ge-0/0/0",
		Direction: "rx",
		LinkType:  LinkTypeEthernet,
		OrigLen:   64,
		DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0x22}, 64)),
	}); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	raw := buf.Bytes()
	idbCount := 0
	for off := 0; off < len(raw); {
		btype := binary.LittleEndian.Uint32(raw[off : off+4])
		blen := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if btype == pcapngBlockIDB {
			idbCount++
		}
		off += blen
	}
	if idbCount != 1 {
		t.Fatalf("expected reused single IDB, got %d", idbCount)
	}

	if lt, err := CaptureDirectionLinkType("tunnel-inner", false); err != nil || lt != LinkTypeRaw {
		t.Fatalf("tunnel-inner linktype = (%d, %v), want (%d, nil)", lt, err, LinkTypeRaw)
	}
	if _, err := CaptureDirectionLinkType("all", false); err == nil {
		t.Fatalf("expected error for direction=all with format=pcap (allowMixed=false)")
	}
	if lt, err := CaptureDirectionLinkType("all", true); err != nil || lt != LinkTypeEthernet {
		t.Fatalf("all with allowMixed=true = (%d, %v), want (%d, nil)", lt, err, LinkTypeEthernet)
	}
}

func TestPCAPNGWriteInterfaceStatsBlock_20051(t *testing.T) {
	var buf bytes.Buffer
	w := NewPCAPNGStreamWriter(&buf, 256)
	if err := w.WriteInterface(LinkTypeEthernet, "ge-0/0/0"); err != nil {
		t.Fatalf("WriteInterface: %v", err)
	}
	if err := w.WriteInterfaceStats(PCAPNGInterfaceStats{
		InterfaceID: 0,
		TimestampNs: 1700000001_500000000,
		Received:    5002,
		Dropped:     5000,
		Delivered:   2,
		Comment:     "capture aborted: helper EOF",
	}); err != nil {
		t.Fatalf("WriteInterfaceStats: %v", err)
	}

	raw := buf.Bytes()
	var isbBody []byte
	for off := 0; off < len(raw); {
		btype := binary.LittleEndian.Uint32(raw[off : off+4])
		blen := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if blen < 12 || blen%4 != 0 || off+blen > len(raw) {
			t.Fatalf("invalid block length %d at %d", blen, off)
		}
		if btype == pcapngBlockISB {
			isbBody = raw[off+8 : off+blen-4]
		}
		off += blen
	}
	if isbBody == nil {
		t.Fatalf("missing ISB block (0x00000005) in PCAPNG output")
	}
	if len(isbBody) < 12 {
		t.Fatalf("ISB body too short: %d", len(isbBody))
	}
	if ifaceID := binary.LittleEndian.Uint32(isbBody[0:4]); ifaceID != 0 {
		t.Fatalf("ISB interface_id = %d, want 0", ifaceID)
	}
	var gotRecv, gotDrop, gotDeliv uint64
	var gotComment string
	for off := 12; off+4 <= len(isbBody); {
		code := binary.LittleEndian.Uint16(isbBody[off : off+2])
		olen := int(binary.LittleEndian.Uint16(isbBody[off+2 : off+4]))
		off += 4
		if code == pcapngOptEnd {
			break
		}
		val := isbBody[off : off+olen]
		switch code {
		case pcapngOptComm:
			gotComment = string(val)
		case pcapngOptIsbIfRecv:
			gotRecv = binary.LittleEndian.Uint64(val)
		case pcapngOptIsbIfDrop:
			gotDrop = binary.LittleEndian.Uint64(val)
		case pcapngOptIsbDeliv:
			gotDeliv = binary.LittleEndian.Uint64(val)
		}
		off += olen + (4-(olen%4))%4
	}
	if gotRecv != 5002 || gotDrop != 5000 || gotDeliv != 2 {
		t.Fatalf("ISB counters = (recv=%d, drop=%d, deliv=%d), want (5002, 5000, 2)", gotRecv, gotDrop, gotDeliv)
	}
	if gotComment != "capture aborted: helper EOF" {
		t.Fatalf("ISB comment = %q, want %q", gotComment, "capture aborted: helper EOF")
	}
}
