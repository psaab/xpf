package cluster

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestGreTxSeqCodecRoundTripAndValidation20724(t *testing.T) {
	t.Parallel()

	input := []userspace.GreTxSeqWire{
		{
			OuterFamily:    "inet",
			Source:         "192.0.2.1",
			Destination:    "192.0.2.2",
			Key:            0x12345678,
			TransportTable: "",
			TxSeq:          5_000_000,
		},
		{
			OuterFamily:    "inet6",
			Source:         "2001:db8::1",
			Destination:    "2001:db8::2",
			Key:            0xdeadbeef,
			TransportTable: "blue",
			TxSeq:          0, // wrapped-to-0 live counter must round-trip intact
		},
	}

	raw, err := encodeGreTxSeqSnapshot(input)
	if err != nil {
		t.Fatalf("encodeGreTxSeqSnapshot: %v", err)
	}
	if len(raw)+fullSetSeqTrailerLen > mustCap(t, syncMsgGreTxSeq) {
		t.Fatalf("encoded length %d exceeds cap %d", len(raw)+fullSetSeqTrailerLen, mustCap(t, syncMsgGreTxSeq))
	}

	decoded, ok := decodeGreTxSeqSnapshot(raw)
	if !ok {
		t.Fatal("decodeGreTxSeqSnapshot rejected valid frame")
	}
	if len(decoded) != len(input) {
		t.Fatalf("decoded len = %d, want %d", len(decoded), len(input))
	}
	for i := range input {
		if decoded[i] != input[i] {
			t.Fatalf("decoded[%d] = %+v, want %+v", i, decoded[i], input[i])
		}
	}

	// Trailing garbage, truncation, and unknown version must fail closed.
	if _, ok := decodeGreTxSeqSnapshot(append(append([]byte(nil), raw...), 0x42)); ok {
		t.Fatal("decodeGreTxSeqSnapshot accepted trailing byte")
	}
	if _, ok := decodeGreTxSeqSnapshot(raw[:len(raw)-1]); ok {
		t.Fatal("decodeGreTxSeqSnapshot accepted truncated frame")
	}
	badVer := append([]byte(nil), raw...)
	badVer[0] = 99
	if _, ok := decodeGreTxSeqSnapshot(badVer); ok {
		t.Fatal("decodeGreTxSeqSnapshot accepted unknown version")
	}
	// Empty snapshot (count == 0) must fail closed (#20724 review P1).
	emptyFrame := []byte{greTxSeqWireVersion, 0, 0, 0, 0}
	if _, ok := decodeGreTxSeqSnapshot(emptyFrame); ok {
		t.Fatal("decodeGreTxSeqSnapshot accepted count == 0")
	}
	if _, err := encodeGreTxSeqSnapshot(nil); err == nil {
		t.Fatal("encodeGreTxSeqSnapshot accepted empty slice")
	}
	// IPv4-mapped IPv6 (::ffff:192.0.2.1) under famByte == 6 must be rejected.
	v4MappedPayload := buildV4MappedV6GreTxSeqPayloadForTest()
	if _, ok := decodeGreTxSeqSnapshot(v4MappedPayload); ok {
		t.Fatal("decodeGreTxSeqSnapshot accepted IPv4-mapped IPv6 under famByte == 6")
	}
	if _, err := encodeGreTxSeqSnapshot([]userspace.GreTxSeqWire{{
		OuterFamily: "inet6",
		Source:      "::ffff:192.0.2.1",
		Destination: "2001:db8::2",
		Key:         1,
		TxSeq:       1,
	}}); err == nil {
		t.Fatal("encodeGreTxSeqSnapshot accepted IPv4-mapped IPv6")
	}
}

func buildV4MappedV6GreTxSeqPayloadForTest() []byte {
	// version(1) + count(4) + fam(1=6) + src(16) + dst(16) + key(4) + tx_seq(4) + tblLen(2=0)
	buf := make([]byte, 5+1+16+16+4+4+2)
	buf[0] = greTxSeqWireVersion
	binary.LittleEndian.PutUint32(buf[1:5], 1)
	buf[5] = 6
	// ::ffff:192.0.2.1
	buf[6+10] = 0xff
	buf[6+11] = 0xff
	buf[6+12] = 192
	buf[6+13] = 0
	buf[6+14] = 2
	buf[6+15] = 1
	// 2001:db8::2
	buf[22+0] = 0x20
	buf[22+1] = 0x01
	buf[22+2] = 0x0d
	buf[22+3] = 0xb8
	buf[22+15] = 0x02
	return buf
}

func TestGreTxSeqHandleMessageSequencingAndQueueDelivery20724(t *testing.T) {
	t.Parallel()

	sample := []userspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          5_000_000,
	}}
	base, err := encodeGreTxSeqSnapshot(sample)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	var got [][]userspace.GreTxSeqWire
	var cbErr error
	rec := &SessionSync{
		OnGreTxSeqsReceived: func(entries []userspace.GreTxSeqWire) error {
			if cbErr != nil {
				return cbErr
			}
			got = append(got, append([]userspace.GreTxSeqWire(nil), entries...))
			return nil
		},
	}

	// Unsequenced / zero incarnation / zero seq / malformed rejected.
	if rec.handleMessage(nil, syncMsgGreTxSeq, base) {
		t.Fatal("handleMessage accepted unsequenced syncMsgGreTxSeq")
	}
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 0, 1)) {
		t.Fatal("handleMessage accepted incarnation=0")
	}
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 7, 0)) {
		t.Fatal("handleMessage accepted seq=0")
	}
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq([]byte{1, 2, 3}, 7, 1)) {
		t.Fatal("handleMessage accepted malformed binary payload")
	}
	// count==0 and IPv4-mapped IPv6 must fail closed WITHOUT advancing greTxSeqRecvSeq.
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq([]byte{greTxSeqWireVersion, 0, 0, 0, 0}, 7, 5)) {
		t.Fatal("handleMessage accepted count == 0 payload")
	}
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(buildV4MappedV6GreTxSeqPayloadForTest(), 7, 5)) {
		t.Fatal("handleMessage accepted IPv4-mapped IPv6 payload")
	}

	// Callback error rejects before advancing guard so retry at same seq succeeds.
	cbErr = errors.New("apply rejected")
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 7, 5)) {
		t.Fatal("handleMessage returned true when callback errored")
	}
	cbErr = nil
	if !rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 7, 5)) {
		t.Fatal("handleMessage rejected valid retry after callback error")
	}
	// Duplicate or older sequence rejected.
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 7, 5)) {
		t.Fatal("handleMessage accepted duplicate seq 5")
	}
	if rec.handleMessage(nil, syncMsgGreTxSeq, appendFullSetSeq(base, 7, 4)) {
		t.Fatal("handleMessage accepted stale seq 4")
	}

	// Live QueueGreTxSeqs wire delivery across a net.Pipe into handleMessage.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	sender.syncEpoch = 9
	sender.installConn(0, c1)

	wrapped := []userspace.GreTxSeqWire{{
		OuterFamily:    "inet",
		Source:         "192.0.2.1",
		Destination:    "192.0.2.2",
		Key:            0x12345678,
		TransportTable: "blue",
		TxSeq:          0,
	}}
	sentCh := make(chan bool, 1)
	go func() {
		sentCh <- sender.QueueGreTxSeqs(wrapped)
	}()

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [syncHeaderSize]byte
	if _, err := io.ReadFull(c2, hdr[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	frameType := hdr[4]
	if frameType != syncMsgGreTxSeq {
		t.Fatalf("wire frameType = %d, want %d", frameType, syncMsgGreTxSeq)
	}
	plen := binary.LittleEndian.Uint32(hdr[8:12])
	framePayload := make([]byte, plen)
	if _, err := io.ReadFull(c2, framePayload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if !<-sentCh {
		t.Fatal("QueueGreTxSeqs returned false on connected pipe")
	}
	if !rec.handleMessage(nil, frameType, framePayload) {
		t.Fatal("receiver rejected QueueGreTxSeqs wire frame")
	}
	if len(got) != 2 || len(got[1]) != 1 || got[1][0].TxSeq != 0 {
		t.Fatalf("received entries = %+v, want wrapped TxSeq=0 as second delivery", got)
	}
}
