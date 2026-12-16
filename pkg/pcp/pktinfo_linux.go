//go:build linux

package pcp

import (
	"fmt"
	"math"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ipPktInfoRecv is IP_PKTINFO on Linux (receive/send ancillary local dst+ifindex).
const ipPktInfoRecv = unix.IP_PKTINFO

// armPktinfoControl enables IP_PKTINFO / IPV6_RECVPKTINFO on the PCP UDP
// listener socket so replies are sourced from the exact local destination
// address (including VRRP VIPs) the client queried (#20014).
func armPktinfoControl(fd uintptr, network string, requestedNetwork string) error {
	if network == "udp4" {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipPktInfoRecv, 1); err != nil {
			return fmt.Errorf("pcp: enable IP_PKTINFO: %w", err)
		}
		return nil
	}
	if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
		return fmt.Errorf("pcp: enable IPV6_RECVPKTINFO: %w", err)
	}
	// Dual-stack ("udp") AF_INET6 sockets deliver IPv4 packets through the IPv4
	// cmsg path, which requires IP_PKTINFO in addition to IPV6_RECVPKTINFO.
	if requestedNetwork == "" || requestedNetwork == "udp" {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipPktInfoRecv, 1)
	}
	return nil
}

type pktinfo struct {
	ifindex int
	dst     netip.Addr
}

func parsePktinfo(oob []byte) pktinfo {
	if len(oob) == 0 {
		return pktinfo{}
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return pktinfo{}
	}
	for i := range msgs {
		m := &msgs[i]
		switch {
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_PKTINFO:
			if len(m.Data) < unix.SizeofInet4Pktinfo {
				continue
			}
			info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			addr := netip.AddrFrom4(info.Addr)
			specDst := netip.AddrFrom4(info.Spec_dst)
			dst := specDst
			if addr != specDst {
				// Non-local destination (e.g. subnet directed broadcast where
				// info.Addr is x.y.z.255 and info.Spec_dst is the interface's
				// local unicast IP). Never echo info.Addr back as a reply
				// source; prefer info.Spec_dst only when it is a valid unicast
				// IPv4 address (#20014).
				if !isValidUnicastIPv4(specDst) {
					dst = netip.Addr{}
				}
			}
			return pktinfo{
				ifindex: int(info.Ifindex),
				dst:     dst,
			}
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_PKTINFO:
			if len(m.Data) < unix.SizeofInet6Pktinfo {
				continue
			}
			info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			return pktinfo{
				ifindex: int(info.Ifindex),
				dst:     netip.AddrFrom16(info.Addr).Unmap(),
			}
		}
	}
	return pktinfo{}
}

func isValidUnicastIPv4(a netip.Addr) bool {
	return a.IsValid() && a.Is4() && !a.IsUnspecified() && !a.IsMulticast() && a.As4() != [4]byte{255, 255, 255, 255}
}

func isUserspaceReinjectTUNName(name string) bool {
	return name == "xpf-usp0" || name == "xpf-usp1" || name == "xpf-usp2"
}

func isUserspaceReinjectTUN(rawConn syscall.RawConn, ifindex int) bool {
	if rawConn == nil || ifindex <= 0 || ifindex > math.MaxInt32 {
		return false
	}
	var matched bool
	if err := rawConn.Control(func(fd uintptr) {
		var ifr unix.Ifreq
		ifr.SetUint32(uint32(ifindex))
		if err := unix.IoctlIfreq(int(fd), unix.SIOCGIFNAME, &ifr); err != nil {
			return
		}
		matched = isUserspaceReinjectTUNName(ifr.Name())
	}); err != nil {
		return false
	}
	return matched
}

// replyOOB builds an IP_PKTINFO or IPV6_PKTINFO control message pinning the
// reply's source IP to the unicast local destination address the client
// queried (e.g. a VRRP virtual address, #20014). Returns nil when no valid
// unicast destination was captured.
func (p pktinfo) replyOOB(pinEgress bool) []byte {
	dst := p.dst.Unmap()
	if !dst.IsValid() || dst.IsUnspecified() || dst.IsMulticast() {
		return nil
	}
	if dst.Is4() {
		a4 := dst.As4()
		if a4 == [4]byte{255, 255, 255, 255} {
			return nil
		}
		var info unix.Inet4Pktinfo
		if pinEgress && p.ifindex > 0 {
			info.Ifindex = int32(p.ifindex)
		}
		info.Spec_dst = a4
		info.Addr = a4
		return unix.PktInfo4(&info)
	}
	var info unix.Inet6Pktinfo
	if pinEgress && p.ifindex > 0 {
		info.Ifindex = uint32(p.ifindex)
	}
	info.Addr = dst.As16()
	return unix.PktInfo6(&info)
}
