package daemon

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/snmp"
	"github.com/vishvananda/netlink"
)

func buildSNMPv2cGetIfType20840(community string, reqID byte, ifIndex byte) []byte {
	// OID 1.3.6.1.2.1.2.2.1.3.<ifIndex> (ifType)
	oidVal := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, ifIndex}
	oid := append([]byte{0x06, byte(len(oidVal))}, oidVal...)
	vb := append([]byte{0x30, byte(len(oid) + 2)}, oid...)
	vb = append(vb, 0x05, 0x00) // NULL
	vbl := append([]byte{0x30, byte(len(vb))}, vb...)
	pduBody := []byte{
		0x02, 0x01, reqID, // request-id
		0x02, 0x01, 0x00, // error-status
		0x02, 0x01, 0x00, // error-index
	}
	pduBody = append(pduBody, vbl...)
	pdu := append([]byte{0xa0, byte(len(pduBody))}, pduBody...)
	msgBody := []byte{0x02, 0x01, 0x01} // SNMPv2c
	msgBody = append(msgBody, 0x04, byte(len(community)))
	msgBody = append(msgBody, []byte(community)...)
	msgBody = append(msgBody, pdu...)
	return append([]byte{0x30, byte(len(msgBody))}, msgBody...)
}

func decodeBERLen20840(t *testing.T, data []byte) (int, []byte) {
	t.Helper()
	if len(data) == 0 {
		t.Fatal("truncated BER length")
	}
	if data[0] < 0x80 {
		return int(data[0]), data[1:]
	}
	nBytes := int(data[0] & 0x7f)
	if nBytes == 0 || nBytes > 4 || len(data) < 1+nBytes {
		t.Fatalf("invalid BER length byte 0x%02x", data[0])
	}
	val := 0
	for i := 0; i < nBytes; i++ {
		val = (val << 8) | int(data[1+i])
	}
	return val, data[1+nBytes:]
}

func parseSNMPv2cGetInteger20840(t *testing.T, pkt []byte) int {
	t.Helper()
	if len(pkt) < 2 || pkt[0] != 0x30 {
		t.Fatalf("expected outer SEQUENCE, got %x", pkt)
	}
	_, body := decodeBERLen20840(t, pkt[1:])
	// Skip version (INTEGER) and community (OCTET STRING).
	for i := 0; i < 2; i++ {
		l, rest := decodeBERLen20840(t, body[1:])
		body = rest[l:]
	}
	if len(body) < 2 || body[0] != 0xa2 {
		t.Fatalf("expected GetResponse PDU (0xa2), got 0x%02x", body[0])
	}
	_, pdu := decodeBERLen20840(t, body[1:])
	// Skip request-id, error-status, error-index.
	for i := 0; i < 3; i++ {
		l, rest := decodeBERLen20840(t, pdu[1:])
		pdu = rest[l:]
	}
	if len(pdu) < 2 || pdu[0] != 0x30 {
		t.Fatalf("expected VarBindList SEQUENCE, got %x", pdu)
	}
	_, vbl := decodeBERLen20840(t, pdu[1:])
	if len(vbl) < 2 || vbl[0] != 0x30 {
		t.Fatalf("expected VarBind SEQUENCE, got %x", vbl)
	}
	_, vb := decodeBERLen20840(t, vbl[1:])
	// Skip OID.
	if len(vb) < 2 || vb[0] != 0x06 {
		t.Fatalf("expected OID tag 0x06, got 0x%02x", vb[0])
	}
	oidLen, rest := decodeBERLen20840(t, vb[1:])
	val := rest[oidLen:]
	if len(val) < 2 || val[0] != 0x02 {
		t.Fatalf("expected INTEGER tag 0x02 for ifType, got 0x%02x", val[0])
	}
	vLen, vBytes := decodeBERLen20840(t, val[1:])
	if vLen == 0 || len(vBytes) < vLen {
		t.Fatalf("truncated INTEGER value len=%d", vLen)
	}
	n := 0
	for i := 0; i < vLen; i++ {
		n = (n << 8) | int(vBytes[i])
	}
	return n
}

func TestBuildSNMPIfDataClassifiesTuntapByMode20840(t *testing.T) {
	prevLister := snmpLinkLister
	prevSpeed := snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister = prevLister
		snmpLinkSpeedReader = prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	links := []netlink.Link{
		&testLink{attrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&testLink{attrs: netlink.LinkAttrs{Index: 2, Name: "ge-0-0-0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Tuntap{
			LinkAttrs: netlink.LinkAttrs{Index: 3, Name: "wg0", Flags: net.FlagUp, OperState: netlink.OperUp},
			Mode:      netlink.TUNTAP_MODE_TUN,
		},
		&netlink.Tuntap{
			LinkAttrs: netlink.LinkAttrs{Index: 4, Name: "tap0", Flags: net.FlagUp, OperState: netlink.OperUp},
			Mode:      netlink.TUNTAP_MODE_TAP,
		},
	}
	snmpLinkLister = func() ([]netlink.Link, error) { return links, nil }

	// 1. Direct provider seam check.
	rows := buildSNMPIfData()
	byName := make(map[string]snmp.IfData, len(rows))
	for _, row := range rows {
		byName[row.IfName] = row
	}
	wantByName := map[string]int{
		"lo":       24,  // softwareLoopback
		"ge-0-0-0": 6,   // ethernetCsmacd
		"wg0":      131, // tunnel (TUNTAP_MODE_TUN)
		"tap0":     6,   // ethernetCsmacd (TUNTAP_MODE_TAP)
	}
	for name, wantType := range wantByName {
		row, ok := byName[name]
		if !ok {
			t.Fatalf("missing ifTable row for %q in %+v", name, rows)
		}
		if row.IfType != wantType {
			t.Fatalf("buildSNMPIfData %q ifType = %d, want %d", name, row.IfType, wantType)
		}
	}

	// 2. End-to-end production agent wire encoding check (UDP/161 in testguard netns).
	d := &Daemon{
		daemonCtx:        context.Background(),
		snmpBootsPath:    filepath.Join(t.TempDir(), "engineboots"),
		snmpEngineIDPath: filepath.Join(t.TempDir(), "engine-id"),
		linkStateList:    snmpLinkLister,
		linkStateSubscribe: func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
			go func() {
				defer close(ch)
				<-done
			}()
			return nil
		},
	}
	d.snmpReconMu.Lock()
	err := d.startSNMPLocked(snmpEnabledConfig())
	d.snmpReconMu.Unlock()
	if err != nil {
		t.Fatalf("startSNMPLocked: %v", err)
	}
	t.Cleanup(d.teardownSNMP)

	mgr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen UDP manager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	server := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 161}

	wireCases := []struct {
		name     string
		ifIndex  byte
		reqID    byte
		wantType int
	}{
		{name: "lo", ifIndex: 1, reqID: 11, wantType: 24},
		{name: "ge-0-0-0", ifIndex: 2, reqID: 12, wantType: 6},
		{name: "wg0", ifIndex: 3, reqID: 13, wantType: 131},
		{name: "tap0", ifIndex: 4, reqID: 14, wantType: 6},
	}
	buf := make([]byte, 2048)
	for _, tc := range wireCases {
		if err := mgr.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.WriteToUDP(buildSNMPv2cGetIfType20840("public", tc.reqID, tc.ifIndex), server); err != nil {
			t.Fatalf("write GET %s: %v", tc.name, err)
		}
		n, _, err := mgr.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read GetResponse %s: %v", tc.name, err)
		}
		got := parseSNMPv2cGetInteger20840(t, buf[:n])
		if got != tc.wantType {
			t.Fatalf("wire SNMP ifType for %s (ifIndex %d) = %d, want %d", tc.name, tc.ifIndex, got, tc.wantType)
		}
	}
}
