//go:build linux

package trafficgen

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// afPacketMaxDiscardPerRecv bounds consecutive discarded reads (e.g.
// PACKET_OUTGOING loopback copies or EINTR) per Recv turn so the read lock is
// released promptly for Close() and Sink.Run can recheck context cancellation.
const afPacketMaxDiscardPerRecv = 64

// AFPacketBackend binds a Linux AF_PACKET SOCK_RAW socket directly to a netdev
// (physical NIC or veth) for line-rate L2 frame injection and capture.
// Requires root or CAP_NET_RAW.
type AFPacketBackend struct {
	mu           sync.RWMutex
	closing      atomic.Bool
	fd           int
	closed       bool
	sll          unix.SockaddrLinklayer
	rxBuf        []byte
	maxDiscard   int
	pendingDrops atomic.Uint64
	enobufs      atomic.Uint64
	recvmsg      func(fd int, p, oob []byte, flags int) (int, int, int, unix.Sockaddr, error)
	getStats     func(fd int) (unix.TpacketStats, error)
	closeFD      func(fd int) error
}

func defaultAFPacketStats(fd int) (unix.TpacketStats, error) {
	st, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil || st == nil {
		return unix.TpacketStats{}, err
	}
	return *st, nil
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
	if a.closing.Load() {
		return 0, syscall.EBADF
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed || a.closing.Load() {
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

func isTransientAFPacketReadErr(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.ENOBUFS)
}

func (a *AFPacketBackend) Recv(fn func(frame []byte, rxNanos int64)) (int, error) {
	if a.closing.Load() {
		return 0, syscall.EBADF
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed || a.closing.Load() {
		return 0, syscall.EBADF
	}
	limit := a.maxDiscard
	if limit <= 0 {
		limit = afPacketMaxDiscardPerRecv
	}
	recvFn := a.recvmsg
	if recvFn == nil {
		recvFn = unix.Recvmsg
	}
	for discards := 0; discards < limit; {
		if a.closing.Load() {
			return 0, syscall.EBADF
		}
		n, _, flags, from, err := recvFn(a.fd, a.rxBuf, nil, 0)
		if errors.Is(err, syscall.EINTR) {
			discards++
			continue
		}
		if err != nil {
			if errors.Is(err, syscall.ENOBUFS) {
				a.enobufs.Add(1)
			}
			if isTransientAFPacketReadErr(err) {
				return 0, nil
			}
			return 0, err
		}
		if n <= 0 {
			return 0, nil
		}
		if sll, ok := from.(*unix.SockaddrLinklayer); ok && sll.Pkttype == unix.PACKET_OUTGOING {
			// Skip locally transmitted frames looped back on ETH_P_ALL, bounded per
			// turn so Close() and context cancellation are never starved.
			discards++
			continue
		}
		if flags&unix.MSG_TRUNC != 0 {
			// Never silently accept a truncated frame as valid.
			return 0, nil
		}
		fn(a.rxBuf[:n], time.Now().UnixNano())
		return 1, nil
	}
	return 0, nil
}

func (a *AFPacketBackend) sampleStatsLocked() error {
	if a.closed || (a.fd < 0 && a.getStats == nil) {
		return nil
	}
	fn := a.getStats
	if fn == nil {
		fn = defaultAFPacketStats
	}
	st, err := fn(a.fd)
	if err != nil {
		return err
	}
	if st.Drops > 0 {
		a.pendingDrops.Add(uint64(st.Drops))
	}
	return nil
}

// DrainRxDrops reads PACKET_STATISTICS on the AF_PACKET socket (which resets
// the kernel's per-socket tp_drops counter) and returns accumulated receive
// drops since the previous call (#20149). If PACKET_STATISTICS reports zero
// drops while ENOBUFS was observed on Recvmsg, the ENOBUFS count is returned
// so receive-side overflow is never silently lost.
func (a *AFPacketBackend) DrainRxDrops() (uint64, error) {
	a.mu.RLock()
	var err error
	if !a.closed {
		err = a.sampleStatsLocked()
	}
	a.mu.RUnlock()
	drops := a.pendingDrops.Swap(0)
	enobufs := a.enobufs.Swap(0)
	if drops == 0 && enobufs > 0 {
		drops = enobufs
	}
	return drops, err
}

func (a *AFPacketBackend) Close() error {
	a.closing.Store(true)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	// Preserve any unread kernel tp_drops before closing the socket fd.
	_ = a.sampleStatsLocked()
	a.closed = true
	if a.closeFD != nil {
		return a.closeFD(a.fd)
	}
	return unix.Close(a.fd)
}
