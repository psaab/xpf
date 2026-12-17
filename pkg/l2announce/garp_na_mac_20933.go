package l2announce

import (
	"fmt"
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/linuxsock"
	"golang.org/x/sys/unix"
)

// SendGratuitousARPBurstGatedWithMAC sends a gated gratuitous ARP burst for ip
// on iface using an explicit 6-octet Ethernet/ARP source MAC (such as an RFC
// VRRP virtual MAC `00:00:5e:00:01:<vrid>`, #20933). When srcMAC is empty or
// not 6 octets, it falls back to the interface's hardware address.
func SendGratuitousARPBurstGatedWithMAC(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error {
	_, err := sendGratuitousARPBurstGatedWithMACDetailed(iface, ip, srcMAC, count, stillValid)
	return err
}

func sendGratuitousARPBurstGatedWithMACDetailed(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) (bool, error) {
	if len(srcMAC) != 6 {
		return sendGratuitousARPBurstGatedDetailed(iface, ip, count, stillValid)
	}
	if stillValid == nil {
		return false, fmt.Errorf("l2announce: GARP burst on %s requires a non-nil BurstStillValid predicate (#17158)", iface)
	}
	if !stillValid() {
		return false, nil
	}
	if count <= 0 {
		count = 1
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return false, fmt.Errorf("not an IPv4 address: %s", ip)
	}

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false, fmt.Errorf("interface %s: %w", iface, err)
	}

	reqPkt := buildGratuitousARP(srcMAC, ip4, 1)
	repPkt := buildGratuitousARP(srcMAC, ip4, 2)

	fd, err := linuxsock.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ARP)))
	if err != nil {
		return false, fmt.Errorf("raw socket: %w", err)
	}

	addr := unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ARP),
		Ifindex:  ifi.Index,
		Halen:    6,
	}
	copy(addr.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})

	if !stillValid() {
		unix.Close(fd)
		return false, nil
	}
	if err := unix.Sendto(fd, reqPkt, 0, &addr); err != nil {
		unix.Close(fd)
		return false, fmt.Errorf("sendto request: %w", err)
	}
	if !stillValid() {
		unix.Close(fd)
		return true, nil
	}
	if err := unix.Sendto(fd, repPkt, 0, &addr); err != nil {
		unix.Close(fd)
		return false, fmt.Errorf("sendto reply: %w", err)
	}

	slog.Info("l2announce: sent gratuitous ARP burst (1st pair, virtual MAC)",
		"interface", iface, "ip", ip4.String(), "src_mac", srcMAC.String(), "total", count)

	if count > 1 {
		go runARPBurstFollowups(fd, iface, ip4.String(), reqPkt, repPkt, addr, count, stillValid)
	} else {
		unix.Close(fd)
	}
	return true, nil
}

// SendGratuitousIPv6BurstGatedWithMAC sends a gated unsolicited IPv6 Neighbor
// Advertisement burst for ip on iface using an explicit 6-octet Ethernet/TLLADDR
// source MAC (such as an RFC VRRP virtual MAC `00:00:5e:00:02:<vrid>`, #20933).
// When srcMAC is empty or not 6 octets, it falls back to the interface's MAC.
func SendGratuitousIPv6BurstGatedWithMAC(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error {
	_, err := sendGratuitousIPv6BurstGatedWithMACDetailed(iface, ip, srcMAC, count, stillValid)
	return err
}

func sendGratuitousIPv6BurstGatedWithMACDetailed(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) (bool, error) {
	if len(srcMAC) != 6 {
		return sendGratuitousIPv6BurstGatedDetailed(iface, ip, count, stillValid)
	}
	if stillValid == nil {
		return false, fmt.Errorf("l2announce: IPv6 NA burst on %s requires a non-nil BurstStillValid predicate (#17158)", iface)
	}
	if !stillValid() {
		return false, nil
	}
	if count <= 0 {
		count = 1
	}

	ip6 := ip.To16()
	if ip6 == nil || ip6.To4() != nil {
		return false, fmt.Errorf("not an IPv6 address: %s", ip)
	}

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false, fmt.Errorf("interface %s: %w", iface, err)
	}
	pkt := buildVIPUnsolicitedNA(srcMAC, ip6)
	return sendUnsolicitedIPv6NABurstGatedDetailed(iface, ifi, ip6, pkt, count, stillValid)
}

// BuildGratuitousARPFrame builds an Ethernet+ARP gratuitous frame with an
// explicit source MAC (used by VRRP vMAC / IRB flooding unit tests and callers,
// #20933/#20934/#20936). opcode: 1 = Request, 2 = Reply.
func BuildGratuitousARPFrame(srcMAC net.HardwareAddr, ip net.IP, opcode uint16) ([]byte, error) {
	if len(srcMAC) != 6 {
		return nil, fmt.Errorf("invalid source MAC length %d", len(srcMAC))
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("not an IPv4 address: %s", ip)
	}
	return buildGratuitousARP(srcMAC, ip4, opcode), nil
}

// BuildUnsolicitedNAFrame builds an Ethernet+IPv6+ICMPv6 unsolicited Neighbor
// Advertisement frame with an explicit source MAC (#20933/#20934/#20936).
func BuildUnsolicitedNAFrame(srcMAC net.HardwareAddr, ip net.IP) ([]byte, error) {
	if len(srcMAC) != 6 {
		return nil, fmt.Errorf("invalid source MAC length %d", len(srcMAC))
	}
	ip6 := ip.To16()
	if ip6 == nil || ip6.To4() != nil {
		return nil, fmt.Errorf("not an IPv6 address: %s", ip)
	}
	return buildVIPUnsolicitedNA(srcMAC, ip6), nil
}
