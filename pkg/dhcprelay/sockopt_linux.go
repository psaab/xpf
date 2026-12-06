package dhcprelay

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// setBindToDevice sets SO_BINDTODEVICE on the given file descriptor.
func setBindToDevice(fd uintptr, ifaceName string) error {
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName)
}

// setReusePort sets SO_REUSEADDR and SO_REUSEPORT on the given file
// descriptor. Both are required so that multiple per-interface relay
// listeners can coexist on the wildcard 0.0.0.0:67 bind address without
// EADDRINUSE. Per-interface isolation is preserved because the kernel
// discards SO_BINDTODEVICE-mismatched sockets before the REUSEPORT fanout,
// so each listener only receives its own interface's ingress traffic.
func setReusePort(fd uintptr) error {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
}

// setBroadcast sets SO_BROADCAST on the given file descriptor. Without it,
// Linux returns EACCES when sending to the limited broadcast address
// 255.255.255.255. The client-facing relay socket needs this to deliver
// broadcast OFFER/ACK replies to clients that set the broadcast flag.
func setBroadcast(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
}

// ipv4PktInfoOOBSize is the ancillary control-message buffer size for
// IP_PKTINFO reads on the giaddr:67 server socket (#19285).
var ipv4PktInfoOOBSize = unix.CmsgSpace(unix.SizeofInet4Pktinfo) * 4

// setIPPacketInfo enables IP_PKTINFO on an IPv4 UDP socket so ReadMsgUDP
// returns the kernel-verified ingress interface index (ipi_ifindex) for each
// received datagram (#19285).
func setIPPacketInfo(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
}

// isMsgControlTruncated reports whether ReadMsgUDP truncated ancillary
// control messages (MSG_CTRUNC), in which case IP_PKTINFO metadata cannot
// be trusted.
func isMsgControlTruncated(flags int) bool {
	return flags&unix.MSG_CTRUNC != 0
}

// parseIPv4PktInfoIfindex extracts ipi_ifindex from the IP_PKTINFO control
// message returned by ReadMsgUDP. Returns 0 when absent or malformed.
func parseIPv4PktInfoIfindex(oob []byte) int {
	if len(oob) == 0 {
		return 0
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_PKTINFO &&
			len(m.Data) >= unix.SizeofInet4Pktinfo {
			// struct in_pktinfo begins with int32 ipi_ifindex in host byte order.
			idx := int(int32(binary.NativeEndian.Uint32(m.Data[:4])))
			if idx <= 0 {
				return 0
			}
			return idx
		}
	}
	return 0
}
