//go:build linux

package trafficgen

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// AFPacketBackend binds a Linux AF_PACKET SOCK_RAW socket directly to a netdev
// (physical NIC or veth) for line-rate L2 frame injection and capture.
// Requires root or CAP_NET_RAW.
type AFPacketBackend struct {
	mu     sync.RWMutex
	fd     int
	closed bool
	sll    unix.SockaddrLinklayer
	rxBuf  []byte
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// OpenAFPacket opens and binds an AF_PACKET raw socket to ifName.
func OpenAFPacket(ifName string, rxTimeout time.Duration) (*AFPacketBackend, error) {
	ifi, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("trafficgen: lookup interface %q: %w", ifName, err)
	}
	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return nil, fmt.Errorf("trafficgen: socket(AF_PACKET): %w", err)
	}
	sll := unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifi.Index,
	}
	if err := unix.Bind(fd, &sll); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("trafficgen: bind(%s): %w", ifName, err)
	}
	// Best-effort socket buffer / qdisc bypass tuning for high PPS.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 8<<20)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	const packetQdiscBypass = 20
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, packetQdiscBypass, 1)
	if rxTimeout > 0 {
		tv := unix.NsecToTimeval(rxTimeout.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("trafficgen: SO_RCVTIMEO(%s): %w", ifName, err)
		}
	}
	return &AFPacketBackend{
		fd:    fd,
		sll:   sll,
		rxBuf: make([]byte, 65536),
	}, nil
}

func (a *AFPacketBackend) SendBatch(frames [][]byte) (int, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return 0, syscall.EBADF
	}
	sent := 0
	for _, f := range frames {
		for {
			err := unix.Sendto(a.fd, f, unix.MSG_DONTWAIT, &a.sll)
			if err == nil {
				sent++
				break
			}
			if err == syscall.EINTR {
				continue
			}
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.ENOBUFS {
				return sent, nil
			}
			return sent, err
		}
	}
	return sent, nil
}

func (a *AFPacketBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return 0
	}
	for {
		n, _, flags, from, err := unix.Recvmsg(a.fd, a.rxBuf, nil, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			return 0
		}
		if sll, ok := from.(*unix.SockaddrLinklayer); ok && sll.Pkttype == unix.PACKET_OUTGOING {
			// Skip locally transmitted frames looped back on ETH_P_ALL.
			continue
		}
		if flags&unix.MSG_TRUNC != 0 {
			// Never silently accept a truncated frame as valid.
			return 0
		}
		fn(a.rxBuf[:n], time.Now().UnixNano())
		return 1
	}
}

func (a *AFPacketBackend) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	return unix.Close(a.fd)
}
