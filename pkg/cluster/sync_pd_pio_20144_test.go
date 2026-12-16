package cluster

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPDPIOSyncEncodeDecodeAndRetention20144(t *testing.T) {
	in := []PeerPDPIOEntry{
		{
			RAIface:        "reth1.0",
			Prefix:         netip.MustParsePrefix("2600:1234:1000::/64"),
			ValidRemaining: 4 * time.Hour, // must clamp to maxPDPIODeprecateLife (7200s)
		},
		{
			RAIface:        "reth1.100",
			Prefix:         netip.MustParsePrefix("2600:1234:1001::/64"),
			ValidRemaining: 900 * time.Second,
		},
	}

	raw, err := encodePeerPDPIOs(in)
	if err != nil {
		t.Fatalf("encodePeerPDPIOs: %v", err)
	}
	got, ok := decodePeerPDPIOs(raw)
	if !ok {
		t.Fatal("decodePeerPDPIOs failed on valid payload")
	}
	if len(got) != 2 {
		t.Fatalf("decoded len = %d, want 2", len(got))
	}
	if got[0].RAIface != "reth1.0" || got[0].Prefix.String() != "2600:1234:1000::/64" || got[0].ValidRemaining != maxPDPIODeprecateLife {
		t.Fatalf("entry[0] = %+v, want clamped 7200s", got[0])
	}
	if got[1].RAIface != "reth1.100" || got[1].Prefix.String() != "2600:1234:1001::/64" || got[1].ValidRemaining != 900*time.Second {
		t.Fatalf("entry[1] = %+v, want 900s", got[1])
	}

	// Trailing garbage or truncated payload must fail closed.
	if _, ok := decodePeerPDPIOs(append(append([]byte(nil), raw...), 0xff)); ok {
		t.Fatal("decodePeerPDPIOs accepted trailing byte")
	}
	if _, ok := decodePeerPDPIOs(raw[:len(raw)-2]); ok {
		t.Fatal("decodePeerPDPIOs accepted truncated payload")
	}

	// SessionSync handleMessage admits sequenced frame, rejects stale sequence,
	// and retains bounded deprecation records across empty follow-ups until expiry.
	ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
	called := 0
	ss.OnPeerPDPIOReceived = func(entries []PeerPDPIOEntry) {
		called += len(entries)
	}
	if !ss.handleMessage(nil, syncMsgPDPIOSync, appendFullSetSeq(raw, 7, 1)) {
		t.Fatal("handleMessage rejected valid syncMsgPDPIOSync")
	}
	if called != 2 {
		t.Fatalf("OnPeerPDPIOReceived entries = %d, want 2", called)
	}
	if ss.handleMessage(nil, syncMsgPDPIOSync, appendFullSetSeq(raw, 7, 1)) {
		t.Fatal("handleMessage accepted duplicate sequence")
	}

	// Empty update does not erase retained predecessor prefixes.
	emptyRaw, err := encodePeerPDPIOs(nil)
	if err != nil {
		t.Fatalf("encode empty: %v", err)
	}
	if !ss.handleMessage(nil, syncMsgPDPIOSync, appendFullSetSeq(emptyRaw, 7, 2)) {
		t.Fatal("handleMessage rejected valid empty syncMsgPDPIOSync")
	}
	now := time.Now()
	retained := ss.PeerPDPIOs(now)
	if len(retained) != 2 {
		t.Fatalf("PeerPDPIOs after empty update = %+v, want 2 retained entries", retained)
	}
	// After 901s, the 900s entry expires while the 7200s entry remains.
	afterShort := ss.PeerPDPIOs(now.Add(901 * time.Second))
	if len(afterShort) != 1 || afterShort[0].RAIface != "reth1.0" {
		t.Fatalf("PeerPDPIOs(+901s) = %+v, want only reth1.0", afterShort)
	}
	// After 7201s, all entries expire.
	if afterLong := ss.PeerPDPIOs(now.Add(7201 * time.Second)); len(afterLong) != 0 {
		t.Fatalf("PeerPDPIOs(+7201s) = %+v, want empty", afterLong)
	}
}

func TestPDPIOSyncCapabilityGate20144(t *testing.T) {
	sender := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sender.installConn(0, c1)

	in := []PeerPDPIOEntry{{
		RAIface:        "reth1.0",
		Prefix:         netip.MustParsePrefix("2600:1234:1000::/64"),
		ValidRemaining: 1800 * time.Second,
	}}
	if sender.QueuePDPIOSnapshot(in) {
		t.Fatal("QueuePDPIOSnapshot must withhold before peer capabilities are learned")
	}
	sender.peerSnaps.peerSnapshotProtocol.Store(1)
	if sender.QueuePDPIOSnapshot(in) {
		t.Fatal("QueuePDPIOSnapshot must withhold when capFlag2PDPIOSync is absent")
	}

	sender.storePeerCapabilityFlags2(uint32(capFlag2PDPIOSync))
	if !sender.PDPIOSyncCapable() {
		t.Fatal("PDPIOSyncCapable() = false after storing capFlag2PDPIOSync")
	}

	sent := make(chan bool, 1)
	go func() {
		sent <- sender.QueuePDPIOSnapshot(in)
	}()

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [syncHeaderSize]byte
	if _, err := io.ReadFull(c2, hdr[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	if hdr[4] != syncMsgPDPIOSync {
		t.Fatalf("msg type = %d, want syncMsgPDPIOSync (%d)", hdr[4], syncMsgPDPIOSync)
	}
	plen := binary.LittleEndian.Uint32(hdr[8:12])
	payload := make([]byte, plen)
	if _, err := io.ReadFull(c2, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if !<-sent {
		t.Fatal("QueuePDPIOSnapshot returned false after capFlag2PDPIOSync was learned")
	}
}
