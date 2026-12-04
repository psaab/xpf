package linuxsock

import (
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ErrWakeStopped is returned by PpollRecv.Recv when SignalStop has
// fired the wake eventfd. Callers map it (via their own context or
// stopped state) to a clean exit; it never indicates a socket error.
var ErrWakeStopped = errors.New("linuxsock: recv stopped by wake eventfd")

// ErrRecvTimeout is returned by PpollRecv.Recv when a positive timeout
// configured via NewPpollRecvWithTimeout expires before either fd or the
// wake eventfd becomes ready.
var ErrRecvTimeout = errors.New("linuxsock: recv timed out")

// PpollRecv is the shared cancellable raw-receive primitive (#17231).
//
// A bare blocking unix.Recvfrom on an AF_PACKET fd cannot be woken by
// close(2) on Linux: the in-flight syscall holds its own reference to
// the old file description and stays parked until a frame arrives,
// and the freed fd number can be reused by an unrelated socket which
// the parked recv then reads from (the LLDP #16669 hang and the
// proxy-ARP #17231 stale-reply defect are the two copies of this).
//
// PpollRecv instead ppolls on {fd, wakeFD}: Recv waits until fd is
// readable or SignalStop writes the wake eventfd, then reads exactly
// one frame. The socket itself is closed only by Close, which owners
// must call AFTER joining the goroutine parked in Recv
// (signal → join → close), so no recv is ever in flight on a closed
// or reused fd. fd stays blocking: ppoll guarantees readability
// before Recvfrom, so the read itself does not park.
type PpollRecv struct {
	fd      int
	wakeFD  int
	timeout time.Duration
	pollFn  func(fds []unix.PollFd, timeout *unix.Timespec, sigmask *unix.Sigset_t) (int, error)

	stopped   atomic.Bool
	wakeOnce  sync.Once
	closeOnce sync.Once
}

// AttachPollFnForTest replaces ppoll for deterministic readiness tests.
// Production receivers leave this unset.
func (p *PpollRecv) AttachPollFnForTest(fn func(fds []unix.PollFd, timeout *unix.Timespec, sigmask *unix.Sigset_t) (int, error)) {
	p.pollFn = fn
}

// NewPpollRecv wraps fd (already opened via Socket and bound by the
// caller) with a wake eventfd. On error fd is NOT closed; the caller
// retains ownership.
func NewPpollRecv(fd int) (*PpollRecv, error) {
	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &PpollRecv{fd: fd, wakeFD: wakeFD}, nil
}

// NewPpollRecvWithTimeout wraps fd like NewPpollRecv and bounds each Recv
// wait to timeout. When timeout elapses with neither fd nor the wake
// eventfd ready, Recv returns ErrRecvTimeout so callers can run periodic
// liveness or expiry ticks without a bare blocking Recvfrom. timeout must
// be positive; on error fd is NOT closed and the caller retains ownership.
func NewPpollRecvWithTimeout(fd int, timeout time.Duration) (*PpollRecv, error) {
	if timeout <= 0 {
		return nil, errors.New("linuxsock: ppoll recv timeout must be positive")
	}
	p, err := NewPpollRecv(fd)
	if err != nil {
		return nil, err
	}
	p.timeout = timeout
	return p, nil
}

// NewPpollRecvForTest builds a PpollRecv over caller-owned fds for
// tests that drive the real ppoll path against e.g. a socketpair.
// Close closes both fds (deduplicated), SignalStop writes wakeFD.
func NewPpollRecvForTest(fd, wakeFD int) *PpollRecv {
	return &PpollRecv{fd: fd, wakeFD: wakeFD}
}

// FD returns the wrapped socket fd, for Sendto by the owner. It is
// valid until Close; owners must not use it after joining + Close.
func (p *PpollRecv) FD() int { return p.fd }

// WakeFD returns the wake eventfd (tests / diagnostics).
func (p *PpollRecv) WakeFD() int { return p.wakeFD }

// Recv blocks in ppoll on {fd, wakeFD} until a frame is readable,
// SignalStop fires, or the optional timeout from NewPpollRecvWithTimeout
// expires, then reads exactly one frame with Recvfrom. If both are ready
// the frame wins — the wake is level-triggered on the eventfd counter, so
// no wakeup is lost; owners must re-check their context/stopped state
// after every successful Recv before acting on the frame. Returns
// ErrWakeStopped when the wake fires first, or ErrRecvTimeout when a
// configured timeout expires with neither fd ready.
func (p *PpollRecv) Recv(buf []byte) (int, unix.Sockaddr, error) {
	var deadline time.Time
	if p.timeout > 0 {
		deadline = time.Now().Add(p.timeout)
	}
	for {
		fds := []unix.PollFd{
			{Fd: int32(p.fd), Events: unix.POLLIN},
			{Fd: int32(p.wakeFD), Events: unix.POLLIN},
		}
		var ts *unix.Timespec
		if p.timeout > 0 {
			rem := time.Until(deadline)
			if rem <= 0 {
				if p.stopped.Load() {
					return 0, nil, ErrWakeStopped
				}
				return 0, nil, ErrRecvTimeout
			}
			t := unix.NsecToTimespec(rem.Nanoseconds())
			ts = &t
		}
		poll := unix.Ppoll
		if p.pollFn != nil {
			poll = p.pollFn
		}
		n, err := poll(fds, ts, nil)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return 0, nil, err
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			break
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			// RX error readiness (e.g. AF_PACKET ENETDOWN): consume the
			// pending socket error via Recvfrom so the caller's receive
			// error backoff engages instead of busy-spinning on ppoll.
			break
		}
		if fds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			return 0, nil, ErrWakeStopped
		}
		if n == 0 && p.timeout > 0 {
			if p.stopped.Load() {
				return 0, nil, ErrWakeStopped
			}
			return 0, nil, ErrRecvTimeout
		}
		// Spurious wakeup with neither fd readable: poll again.
	}
	return unix.Recvfrom(p.fd, buf, 0)
}

// SignalStop wakes a Recv parked in ppoll. It is idempotent and
// non-blocking. A receiver built without a wake fd (wakeFD <= 0)
// skips the write.
func (p *PpollRecv) SignalStop() {
	p.stopped.Store(true)
	if p.wakeFD <= 0 {
		return
	}
	p.wakeOnce.Do(func() {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], 1)
		_, _ = unix.Write(p.wakeFD, b[:])
	})
}

// Close releases the socket and the wake eventfd. It is idempotent.
// It MUST only run after the goroutine parked in Recv has returned
// (signal → join → close): closing fd while a Recvfrom is parked on
// it does not wake that syscall and frees the fd number for reuse
// under the parked reader.
func (p *PpollRecv) Close() {
	p.closeOnce.Do(func() {
		unix.Close(p.fd)
		if p.wakeFD > 0 && p.wakeFD != p.fd {
			unix.Close(p.wakeFD)
		}
	})
}
