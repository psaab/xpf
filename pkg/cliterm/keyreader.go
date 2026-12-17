package cliterm

import (
	"io"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const monitorPollTimeoutMs = 50

// MonitorKeyReader reads single bytes from r and forwards them on keyCh until
// done is closed or r reaches genuine EOF/hangup/error.
//
// When r exposes a Unix file descriptor via syscall.Conn (e.g. os.Stdin or a
// PTY slave *os.File), MonitorKeyReader polls the fd with a bounded timeout
// via unix.Poll and performs unix.Read only when POLLIN is reported. This
// avoids Go's os.File ZeroReadIsEOF conversion, which otherwise turns a raw
// terminal's VMIN=0/VTIME>0 idle zero-byte read into io.EOF and permanently
// kills the reader after one idle interval (#20613).
//
// For non-fd io.Reader implementations (such as unit-test fakes), it falls back
// to r.Read where (0, nil) is treated as an idle poll timeout and any error
// terminates the loop.
func MonitorKeyReader(r io.Reader, keyCh chan<- byte, done <-chan struct{}) {
	if sc, ok := r.(syscall.Conn); ok {
		if rawConn, err := sc.SyscallConn(); err == nil {
			monitorFDKeyReader(rawConn, keyCh, done)
			return
		}
	}
	monitorStreamKeyReader(r, keyCh, done)
}

func monitorFDKeyReader(rawConn syscall.RawConn, keyCh chan<- byte, done <-chan struct{}) {
	var buf [1]byte
	for {
		select {
		case <-done:
			return
		default:
		}

		var (
			gotByte bool
			fatal   bool
		)
		ctrlErr := rawConn.Control(func(fd uintptr) {
			pfd := []unix.PollFd{{
				Fd:     int32(fd),
				Events: unix.POLLIN,
			}}
			n, err := unix.Poll(pfd, monitorPollTimeoutMs)
			if err != nil {
				if err == unix.EINTR {
					return
				}
				fatal = true
				return
			}
			if n == 0 {
				// Idle timeout with no input — re-check done on next iteration.
				return
			}
			revents := pfd[0].Revents
			if revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
				fatal = true
				return
			}
			if revents&unix.POLLIN != 0 {
				rn, rerr := unix.Read(int(fd), buf[:])
				if rerr == unix.EINTR || rerr == unix.EAGAIN {
					return
				}
				if rerr != nil || rn == 0 {
					fatal = true
					return
				}
				gotByte = true
				return
			}
			if revents&unix.POLLHUP != 0 {
				fatal = true
			}
		})
		if ctrlErr != nil || fatal {
			return
		}
		if !gotByte {
			continue
		}
		select {
		case keyCh <- buf[0]:
		case <-done:
			return
		}
	}
}

func monitorStreamKeyReader(r io.Reader, keyCh chan<- byte, done <-chan struct{}) {
	buf := make([]byte, 1)
	for {
		select {
		case <-done:
			return
		default:
		}
		n, err := r.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			// Idle poll timeout with no data — loop and re-check done.
			continue
		}
		select {
		case keyCh <- buf[0]:
		case <-done:
			return
		}
	}
}

// StartMonitorKeyReader launches a MonitorKeyReader goroutine reading from r
// and returns the key channel plus an idempotent stop function. keyCh is closed
// when the reader exits (whether on stop, hangup, EOF, or terminal error) so
// monitor loops wake up immediately instead of spinning with a dead input
// channel (#20613). stop closes done and blocks until the goroutine returns so
// callers can restore termios safely afterward (#3985/#4694).
func StartMonitorKeyReader(r io.Reader) (<-chan byte, func()) {
	keyCh := make(chan byte, 8)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(keyCh)
		MonitorKeyReader(r, keyCh, done)
	}()
	var once sync.Once
	return keyCh, func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}
