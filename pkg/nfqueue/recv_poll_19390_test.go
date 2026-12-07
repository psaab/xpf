package nfqueue

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func timespecToDuration(ts *unix.Timespec) time.Duration {
	if ts == nil {
		return -1
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

func dumpAllStacks19390() string {
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	return string(buf[:n])
}

// TestQueueRecvIdle10msNoBusySpin19390 verifies #19390: an idle Recv with a
// fractional-millisecond deadline does not truncate the sub-millisecond tail
// to poll(fd, 0) and busy-spin. Both the real 2-fd (socket + eventfd) ppoll
// path and deterministic sub-millisecond tails must pass strictly positive
// Timespec values and complete in <= 2 non-EINTR syscalls.
func TestQueueRecvIdle10msNoBusySpin19390(t *testing.T) {
	t.Run("RealPpoll10msIdle", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(fds[1]) })

		wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			_ = unix.Close(fds[0])
			t.Fatalf("eventfd: %v", err)
		}

		// Anchor the clock on the first q.now() inside Recv so a scheduler/GC
		// pause before entering Recv cannot expire the 9.9ms fractional
		// deadline prior to the first ppoll syscall (#8218).
		base := time.Unix(1_700_000_000, 0)
		deadline := base.Add(9900 * time.Microsecond)
		var start time.Time
		var started bool

		var nonEINTRCalls int
		var zeroTimeoutCalls int
		q := &Queue{
			id:        19390,
			fd:        fds[0],
			wakeFD:    wakeFD,
			hasWakeFD: true,
			recvBuf:   make([]byte, 1024),
			nowFn: func() time.Time {
				if !started {
					start = time.Now()
					started = true
					return base
				}
				return base.Add(time.Since(start))
			},
			pollFn: func(pfds []unix.PollFd, ts *unix.Timespec, sigmask *unix.Sigset_t) (int, error) {
				if len(pfds) != 2 || pfds[0].Fd != int32(fds[0]) || pfds[1].Fd != int32(wakeFD) {
					t.Errorf("ppoll fds = %+v, want [fd=%d, wakeFD=%d]", pfds, fds[0], wakeFD)
				}
				if timespecToDuration(ts) <= 0 {
					zeroTimeoutCalls++
				}
				n, perr := unix.Ppoll(pfds, ts, sigmask)
				if perr != unix.EINTR {
					nonEINTRCalls++
				}
				return n, perr
			},
		}
		t.Cleanup(func() { _ = q.Close() })

		pkt, err := q.Recv(deadline)
		if pkt != nil || !errors.Is(err, ErrTimeout) {
			t.Fatalf("Recv idle 9.9ms = (%v, %v), want (nil, ErrTimeout)", pkt, err)
		}
		if zeroTimeoutCalls != 0 {
			t.Fatalf("ppoll received %d zero/non-positive timeouts, want 0 (busy-spin regression)", zeroTimeoutCalls)
		}
		if nonEINTRCalls < 1 || nonEINTRCalls > 2 {
			t.Fatalf("idle 9.9ms Recv made %d non-EINTR ppoll calls, want 1..2", nonEINTRCalls)
		}
	})

	t.Run("SubMillisecondTailDeterministic", func(t *testing.T) {
		now := time.Unix(1_700_000_000, 0)
		deadline := now.Add(10 * time.Millisecond)
		var seen []time.Duration

		q := &Queue{
			id:      19390,
			fd:      -1,
			recvBuf: make([]byte, 1024),
			nowFn:   func() time.Time { return now },
			pollFn: func(_ []unix.PollFd, ts *unix.Timespec, _ *unix.Sigset_t) (int, error) {
				d := timespecToDuration(ts)
				seen = append(seen, d)
				switch len(seen) {
				case 1:
					// Simulate waking 900us before deadline (the exact tail
					// that used to truncate to poll(fd, 0) and busy-spin).
					now = now.Add(9100 * time.Microsecond)
				case 2:
					now = now.Add(900 * time.Microsecond)
				default:
					t.Fatalf("unexpected extra ppoll call #%d with timeout %v", len(seen), d)
				}
				return 0, nil
			},
		}

		pkt, err := q.Recv(deadline)
		if pkt != nil || !errors.Is(err, ErrTimeout) {
			t.Fatalf("Recv sub-ms tail = (%v, %v), want (nil, ErrTimeout)", pkt, err)
		}
		want := []time.Duration{10 * time.Millisecond, 900 * time.Microsecond}
		if len(seen) != len(want) {
			t.Fatalf("ppoll calls = %d (%v), want %d (%v)", len(seen), seen, len(want), want)
		}
		for i := range want {
			if seen[i] != want[i] {
				t.Fatalf("ppoll call[%d] timeout = %v, want %v", i, seen[i], want[i])
			}
		}
	})

	t.Run("PureSubMillisecondAndOneNanosecond", func(t *testing.T) {
		for _, rem := range []time.Duration{250 * time.Microsecond, 1 * time.Nanosecond} {
			now := time.Unix(1_700_000_000, 0)
			deadline := now.Add(rem)
			var seen []time.Duration
			q := &Queue{
				id:      19390,
				fd:      -1,
				recvBuf: make([]byte, 1024),
				nowFn:   func() time.Time { return now },
				pollFn: func(_ []unix.PollFd, ts *unix.Timespec, _ *unix.Sigset_t) (int, error) {
					seen = append(seen, timespecToDuration(ts))
					now = deadline
					return 0, nil
				},
			}
			pkt, err := q.Recv(deadline)
			if pkt != nil || !errors.Is(err, ErrTimeout) {
				t.Fatalf("Recv(%v) = (%v, %v), want (nil, ErrTimeout)", rem, pkt, err)
			}
			if len(seen) != 1 || seen[0] != rem {
				t.Fatalf("Recv(%v) ppoll timeouts = %v, want [%v]", rem, seen, rem)
			}
		}
	})
}

// TestQueueRecvTimeoutZeroAllocs19390 pins the HPC invariant that the real
// production 2-fd (socket + eventfd, pollFn == nil) Queue.Recv timeout path
// performs zero heap allocations per call (no PollFd slice or Timespec escape).
func TestQueueRecvTimeoutZeroAllocs19390(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })

	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fds[0])
		t.Fatalf("eventfd: %v", err)
	}

	q := &Queue{
		id:        19390,
		fd:        fds[0],
		wakeFD:    wakeFD,
		hasWakeFD: true,
		recvBuf:   make([]byte, 1024),
	}
	t.Cleanup(func() { _ = q.Close() })

	allocs := testing.AllocsPerRun(20, func() {
		pkt, rerr := q.Recv(time.Now().Add(500 * time.Microsecond))
		if pkt != nil || !errors.Is(rerr, ErrTimeout) {
			t.Fatalf("Recv idle 500us = (%v, %v), want (nil, ErrTimeout)", pkt, rerr)
		}
	})
	if allocs != 0 {
		t.Fatalf("Queue.Recv 2-fd ppoll timeout path allocated %.1f allocs/op, want 0", allocs)
	}
}

// TestQueueRecvExpiredAndZeroDeadlineImmediate19390 verifies zero and
// already-expired deadlines return ErrTimeout immediately without blocking
// in ppoll, while already-buffered pending packets are still returned.
func TestQueueRecvExpiredAndZeroDeadlineImmediate19390(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	pollCalls := 0
	q := &Queue{
		id:      19390,
		fd:      -1,
		recvBuf: make([]byte, 1024),
		nowFn:   func() time.Time { return now },
		pollFn: func(_ []unix.PollFd, _ *unix.Timespec, _ *unix.Sigset_t) (int, error) {
			pollCalls++
			return 0, nil
		},
	}

	for _, tc := range []struct {
		name     string
		deadline time.Time
	}{
		{name: "zero", deadline: time.Time{}},
		{name: "past", deadline: now.Add(-5 * time.Millisecond)},
		{name: "exact_now", deadline: now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt, err := q.Recv(tc.deadline)
			if pkt != nil || !errors.Is(err, ErrTimeout) {
				t.Fatalf("Recv(%s) = (%v, %v), want (nil, ErrTimeout)", tc.name, pkt, err)
			}
		})
	}
	if pollCalls != 0 {
		t.Fatalf("expired/zero deadlines invoked ppoll %d times, want 0", pollCalls)
	}

	buffered := &Packet{q: q, id: 77}
	q.pending = []*Packet{buffered}
	pkt, err := q.Recv(time.Time{})
	if err != nil || pkt != buffered {
		t.Fatalf("Recv with pending packet = (%v, %v), want (%v, nil)", pkt, err, buffered)
	}
	if pollCalls != 0 {
		t.Fatalf("pending-packet Recv invoked ppoll %d times, want 0", pollCalls)
	}
}

// TestQueueRecvEINTRRecomputesRemaining19390 verifies EINTR retries recompute
// the strictly shrinking remaining Timespec (including sub-millisecond tails)
// without resetting the deadline or looping past expiry.
func TestQueueRecvEINTRRecomputesRemaining19390(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	deadline := now.Add(10 * time.Millisecond)
	steps := []time.Duration{
		3 * time.Millisecond,
		4 * time.Millisecond,
		2500 * time.Microsecond,
		500 * time.Microsecond,
	}
	var seen []time.Duration

	q := &Queue{
		id:      19390,
		fd:      -1,
		recvBuf: make([]byte, 1024),
		nowFn:   func() time.Time { return now },
		pollFn: func(_ []unix.PollFd, ts *unix.Timespec, _ *unix.Sigset_t) (int, error) {
			idx := len(seen)
			if idx >= len(steps) {
				t.Fatalf("EINTR retry did not stop after deadline expired (call #%d)", idx+1)
			}
			seen = append(seen, timespecToDuration(ts))
			now = now.Add(steps[idx])
			return 0, unix.EINTR
		},
	}

	pkt, err := q.Recv(deadline)
	if pkt != nil || !errors.Is(err, ErrTimeout) {
		t.Fatalf("Recv across EINTR = (%v, %v), want (nil, ErrTimeout)", pkt, err)
	}
	want := []time.Duration{
		10 * time.Millisecond,
		7 * time.Millisecond,
		3 * time.Millisecond,
		500 * time.Microsecond,
	}
	if len(seen) != len(want) {
		t.Fatalf("EINTR ppoll calls = %d (%v), want %d (%v)", len(seen), seen, len(want), want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("EINTR ppoll call[%d] = %v, want %v", i, seen[i], want[i])
		}
	}
}

// TestQueueRecvCloseWakesPromptly19390 verifies Close wakes a Recv parked in
// real unix.Ppoll with a long deadline via the eventfd, returns ErrClosed
// without leaking goroutines or hanging shutdown, and keeps Close idempotent.
func TestQueueRecvCloseWakesPromptly19390(t *testing.T) {
	const (
		longDeadline     = 60 * time.Second
		livenessBackstop = 15 * time.Second
	)

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fds[1]) })

	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fds[0])
		t.Fatalf("eventfd: %v", err)
	}

	entered := make(chan struct{})
	var enteredOnce sync.Once
	q := &Queue{
		id:        19390,
		fd:        fds[0],
		wakeFD:    wakeFD,
		hasWakeFD: true,
		recvBuf:   make([]byte, 1024),
		pollFn: func(pfds []unix.PollFd, ts *unix.Timespec, sigmask *unix.Sigset_t) (int, error) {
			enteredOnce.Do(func() { close(entered) })
			return unix.Ppoll(pfds, ts, sigmask)
		},
	}
	t.Cleanup(func() { _ = q.Close() })

	recvDone := make(chan error, 1)
	go func() {
		_, rerr := q.Recv(time.Now().Add(longDeadline))
		recvDone <- rerr
	}()

	select {
	case <-entered:
	case <-time.After(livenessBackstop):
		t.Fatalf("Recv did not enter ppoll within %v:\n%s", livenessBackstop, dumpAllStacks19390())
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- q.Close()
	}()

	var rerr error
	select {
	case rerr = <-recvDone:
	case <-time.After(livenessBackstop):
		t.Fatalf("Recv hung after Close (did not wake from %v ppoll within %v):\n%s",
			longDeadline, livenessBackstop, dumpAllStacks19390())
	}

	var cerr error
	select {
	case cerr = <-closeDone:
	case <-time.After(livenessBackstop):
		t.Fatalf("Close hung waiting for Recv within %v:\n%s", livenessBackstop, dumpAllStacks19390())
	}

	if !errors.Is(rerr, ErrClosed) {
		t.Fatalf("Recv after Close = %v, want ErrClosed", rerr)
	}
	if cerr != nil {
		t.Fatalf("Close returned error: %v", cerr)
	}

	if err := q.Close(); err != nil {
		t.Fatalf("second Close returned error: %v", err)
	}

	postClosePolls := 0
	q.pollFn = func(_ []unix.PollFd, _ *unix.Timespec, _ *unix.Sigset_t) (int, error) {
		postClosePolls++
		return 0, nil
	}
	if _, err := q.Recv(time.Now().Add(time.Second)); !errors.Is(err, ErrClosed) {
		t.Fatalf("Recv on closed queue = %v, want ErrClosed", err)
	}
	if postClosePolls != 0 {
		t.Fatalf("Recv on closed queue invoked ppoll %d times, want 0", postClosePolls)
	}
}

// TestQueueWaitAckSubMillisecondNoTruncate19390 verifies sibling waitAck also
// passes exact nanosecond remaining durations via ppoll instead of truncating
// sub-millisecond tails to 0.
func TestQueueWaitAckSubMillisecondNoTruncate19390(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var seen []time.Duration
	q := &Queue{
		id:    19390,
		fd:    -1,
		nowFn: func() time.Time { return now },
		pollFn: func(_ []unix.PollFd, ts *unix.Timespec, _ *unix.Sigset_t) (int, error) {
			seen = append(seen, timespecToDuration(ts))
			if len(seen) == 1 {
				now = now.Add(5*time.Second - 500*time.Microsecond)
				return 0, unix.EINTR
			}
			now = now.Add(500 * time.Microsecond)
			return 0, nil
		},
	}

	err := q.waitAck(42)
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("waitAck error = %v, want timeout error", err)
	}
	want := []time.Duration{5 * time.Second, 500 * time.Microsecond}
	if len(seen) != len(want) {
		t.Fatalf("waitAck ppoll calls = %d (%v), want %d (%v)", len(seen), seen, len(want), want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("waitAck ppoll call[%d] = %v, want %v", i, seen[i], want[i])
		}
	}
}
