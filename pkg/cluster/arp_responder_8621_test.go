package cluster

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// Forwarding smoke test for the #8621 proxy-ARP responder aliases in
// pkg/cluster -> pkg/l2announce (#17325). Full frame-parser, refusal, and
// header-validation tests live in pkg/l2announce/arp_responder_8621_test.go.
func TestProxyARPResponderForwarding8621(t *testing.T) {
	ourMAC := net.HardwareAddr{0x02, 0xbf, 0x72, 0x16, 0x01, 0x00}
	askerMAC := net.HardwareAddr{0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4}
	poolIP := net.IP{172, 16, 80, 7}
	askerIP := net.IP{172, 16, 80, 174}

	frame := make([]byte, 42)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], askerMAC)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_ARP)
	binary.BigEndian.PutUint16(frame[14:16], 1)
	binary.BigEndian.PutUint16(frame[16:18], 0x0800)
	frame[18] = 6
	frame[19] = 4
	binary.BigEndian.PutUint16(frame[20:22], 1)
	copy(frame[22:28], askerMAC)
	copy(frame[28:32], askerIP)
	copy(frame[38:42], poolIP)

	policy := ARPAnswerPolicy(func(_ string, target net.IP) bool { return target.Equal(poolIP) })
	parsed, err := ParseARPRequest(frame)
	if err != nil {
		t.Fatalf("ParseARPRequest forwarding failed: %v", err)
	}
	if v := DecideARPReply(parsed, ourMAC, "ge-0-0-2.80", policy); v != ARPReplyAnswer {
		t.Fatalf("DecideARPReply forwarding = %v, want ARPReplyAnswer", v)
	}
	directReply, err := BuildARPReply(ourMAC, poolIP, parsed)
	if err != nil || len(directReply) != 42 {
		t.Fatalf("BuildARPReply forwarding failed: len=%d err=%v", len(directReply), err)
	}
	if _, _, _, err := OpenARPReceiver("no-such-iface-17325"); err == nil {
		t.Fatal("OpenARPReceiver on nonexistent interface unexpectedly succeeded")
	}
	reply, req, verdict := HandleARPFrame(frame, ourMAC, "ge-0-0-2.80", policy)
	if verdict != ARPReplyAnswer || reply == nil || req == nil {
		t.Fatalf("HandleARPFrame forwarding failed: verdict=%v reply=%v req=%v", verdict, reply, req)
	}
	if got := net.HardwareAddr(reply[0:6]).String(); got != askerMAC.String() {
		t.Errorf("reply dst MAC = %s, want %s", got, askerMAC)
	}
}
