//go:build linux

package snmp

import (
	"context"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestParsePktinfoUsesSpecDstOverBroadcastAddr20379 verifies that IPv4
// IP_PKTINFO selects Spec_dst (local routing destination) rather than Addr
// (IP header destination), and that on a dual-stack socket where Linux emits
// IPV6_PKTINFO before IP_PKTINFO, parsePktinfo prefers IP_PKTINFO.Spec_dst
// over a v4-mapped broadcast header address.
func TestParsePktinfoUsesSpecDstOverBroadcastAddr20379(t *testing.T) {
	t.Run("ipv4 limited broadcast uses Spec_dst", func(t *testing.T) {
		in := unix.Inet4Pktinfo{
			Ifindex:  7,
			Spec_dst: [4]byte{192, 0, 2, 1},
			Addr:     [4]byte{255, 255, 255, 255},
		}
		got := parsePktinfo(unix.PktInfo4(&in))
		if got.ifindex != 7 {
			t.Fatalf("ifindex = %d, want 7", got.ifindex)
		}
		if !got.dst.Equal(net.IPv4(192, 0, 2, 1)) {
			t.Fatalf("dst = %v, want 192.0.2.1 (Spec_dst)", got.dst)
		}
	})

	t.Run("ipv4 subnet broadcast uses Spec_dst", func(t *testing.T) {
		in := unix.Inet4Pktinfo{
			Ifindex:  9,
			Spec_dst: [4]byte{198, 51, 100, 1},
			Addr:     [4]byte{198, 51, 100, 255},
		}
		got := parsePktinfo(unix.PktInfo4(&in))
		if got.ifindex != 9 || !got.dst.Equal(net.IPv4(198, 51, 100, 1)) {
			t.Fatalf("got %+v, want ifindex=9 dst=198.51.100.1", got)
		}
	})

	t.Run("dual-stack IPV6_PKTINFO followed by IP_PKTINFO prefers Spec_dst", func(t *testing.T) {
		var v6 unix.Inet6Pktinfo
		v6.Ifindex = 11
		copy(v6.Addr[:], net.IPv4(198, 51, 100, 255).To16())

		v4 := unix.Inet4Pktinfo{
			Ifindex:  11,
			Spec_dst: [4]byte{198, 51, 100, 1},
			Addr:     [4]byte{198, 51, 100, 255},
		}
		combined := append(unix.PktInfo6(&v6), unix.PktInfo4(&v4)...)
		got := parsePktinfo(combined)
		if got.ifindex != 11 || !got.dst.Equal(net.IPv4(198, 51, 100, 1)) {
			t.Fatalf("got %+v, want ifindex=11 dst=198.51.100.1", got)
		}
	})

	t.Run("zero Spec_dst falls back to Addr", func(t *testing.T) {
		in := unix.Inet4Pktinfo{
			Ifindex: 4,
			Addr:    [4]byte{10, 0, 0, 5},
		}
		got := parsePktinfo(unix.PktInfo4(&in))
		if got.ifindex != 4 || !got.dst.Equal(net.IPv4(10, 0, 0, 5)) {
			t.Fatalf("got %+v, want ifindex=4 dst=10.0.0.5", got)
		}
	})

	t.Run("pure ipv6 uses IPV6_PKTINFO", func(t *testing.T) {
		var v6 unix.Inet6Pktinfo
		v6.Ifindex = 12
		copy(v6.Addr[:], net.ParseIP("2001:db8::1").To16())
		got := parsePktinfo(unix.PktInfo6(&v6))
		if got.ifindex != 12 || !got.dst.Equal(net.ParseIP("2001:db8::1")) {
			t.Fatalf("got %+v, want ifindex=12 dst=2001:db8::1", got)
		}
	})
}

// TestPktinfoOOBDoesNotPinNonUnicastSource20379 verifies that oob never pins
// broadcast, multicast, or unspecified addresses as the reply source while
// preserving Ifindex pinning for VRF egress routing.
func TestPktinfoOOBDoesNotPinNonUnicastSource20379(t *testing.T) {
	t.Run("ipv4 limited broadcast preserves ifindex with zero Spec_dst", func(t *testing.T) {
		oob := (pktinfo{ifindex: 5, dst: net.IPv4bcast}).oob(true)
		if len(oob) == 0 {
			t.Fatal("expected non-empty oob with pinned ifindex")
		}
		msgs, err := unix.ParseSocketControlMessage(oob)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("ParseSocketControlMessage: msgs=%d err=%v", len(msgs), err)
		}
		info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&msgs[0].Data[0]))
		if info.Ifindex != 5 {
			t.Fatalf("Ifindex = %d, want 5", info.Ifindex)
		}
		if info.Spec_dst != [4]byte{} || info.Addr != [4]byte{} {
			t.Fatalf("broadcast dst must not be pinned: Spec_dst=%v Addr=%v", info.Spec_dst, info.Addr)
		}
	})

	t.Run("ipv4 limited broadcast without egress pin returns nil", func(t *testing.T) {
		if oob := (pktinfo{ifindex: 5, dst: net.IPv4bcast}).oob(false); oob != nil {
			t.Fatalf("expected nil oob when neither source nor egress is pinned, got %x", oob)
		}
	})

	t.Run("ipv6 multicast preserves ifindex with zero Addr", func(t *testing.T) {
		oob := (pktinfo{ifindex: 6, dst: net.ParseIP("ff02::1")}).oob(true)
		if len(oob) == 0 {
			t.Fatal("expected non-empty oob with pinned ifindex")
		}
		msgs, err := unix.ParseSocketControlMessage(oob)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("ParseSocketControlMessage: msgs=%d err=%v", len(msgs), err)
		}
		info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&msgs[0].Data[0]))
		if info.Ifindex != 6 {
			t.Fatalf("Ifindex = %d, want 6", info.Ifindex)
		}
		if info.Addr != [16]byte{} {
			t.Fatalf("multicast IPv6 dst must not be pinned: Addr=%v", info.Addr)
		}
	})
}

// TestDualStackListenSocketControlEnablesIPv4Pktinfo20379 verifies that the
// real listener socket control arms IP_PKTINFO on a dual-stack UDP socket so
// IPv4 datagrams deliver a SOL_IP/IP_PKTINFO cmsg carrying Spec_dst.
func TestDualStackListenSocketControlEnablesIPv4Pktinfo20379(t *testing.T) {
	lc := net.ListenConfig{Control: snmpListenSocketControl()}
	pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	srv, ok := pc.(*net.UDPConn)
	if !ok {
		t.Fatalf("expected *net.UDPConn, got %T", pc)
	}
	port := srv.LocalAddr().(*net.UDPAddr).Port

	cli, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	if err := srv.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 64)
	oob := make([]byte, 256)
	_, oobn, _, _, err := srv.ReadMsgUDP(buf, oob)
	if err != nil {
		t.Fatalf("ReadMsgUDP: %v", err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatalf("ParseSocketControlMessage: %v", err)
	}
	var sawIPv4Pktinfo bool
	for i := range msgs {
		if msgs[i].Header.Level == unix.SOL_IP && msgs[i].Header.Type == unix.IP_PKTINFO {
			sawIPv4Pktinfo = true
			break
		}
	}
	if !sawIPv4Pktinfo {
		t.Fatalf("expected SOL_IP/IP_PKTINFO cmsg on dual-stack socket, got %d cmsgs without it", len(msgs))
	}
	pi := parsePktinfo(oob[:oobn])
	if !pi.dst.Equal(net.IPv4(127, 0, 0, 1)) || pi.ifindex <= 0 {
		t.Fatalf("parsePktinfo = %+v, want dst=127.0.0.1 and ifindex>0", pi)
	}
}
