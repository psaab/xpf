//go:build linux

package trafficgen

import (
	"context"
	"errors"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSinkRunPropagatesAFPacketStatsErrors20614(t *testing.T) {
	statsErr := errors.New("getsockopt PACKET_STATISTICS failed")

	t.Run("initial_clear_failure_returns_error", func(t *testing.T) {
		a := &AFPacketBackend{
			fd:    50,
			rxBuf: make([]byte, 2048),
			getStats: func(_ int) (unix.TpacketStats, error) {
				return unix.TpacketStats{}, statsErr
			},
			recvmsg: func(_ int, _ []byte, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				return 0, 0, 0, nil, syscall.EAGAIN
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		err := sink.Run(context.Background(), 10*time.Millisecond)
		if !errors.Is(err, statsErr) {
			t.Fatalf("Sink.Run with failing initial clear err = %v, want %v", err, statsErr)
		}
	})

	t.Run("final_sample_failure_without_enobufs_returns_error", func(t *testing.T) {
		var calls atomic.Int32
		a := &AFPacketBackend{
			fd:    51,
			rxBuf: make([]byte, 2048),
			getStats: func(_ int) (unix.TpacketStats, error) {
				if calls.Add(1) == 1 {
					return unix.TpacketStats{Packets: 0, Drops: 0}, nil
				}
				return unix.TpacketStats{}, statsErr
			},
			recvmsg: func(_ int, _ []byte, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				return 0, 0, 0, nil, syscall.EAGAIN
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		err := sink.Run(context.Background(), 10*time.Millisecond)
		if !errors.Is(err, statsErr) {
			t.Fatalf("Sink.Run with failing final sample err = %v, want %v", err, statsErr)
		}
	})

	t.Run("successful_zero_then_42_reports_42_drops", func(t *testing.T) {
		var calls atomic.Int32
		a := &AFPacketBackend{
			fd:    52,
			rxBuf: make([]byte, 2048),
			getStats: func(_ int) (unix.TpacketStats, error) {
				if calls.Add(1) == 1 {
					return unix.TpacketStats{Packets: 0, Drops: 0}, nil
				}
				return unix.TpacketStats{Packets: 100, Drops: 42}, nil
			},
			recvmsg: func(_ int, _ []byte, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				return 0, 0, 0, nil, syscall.EAGAIN
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		if err := sink.Run(context.Background(), 10*time.Millisecond); err != nil {
			t.Fatalf("Sink.Run unexpected error: %v", err)
		}
		if got := sink.RxDrops(); got != 42 {
			t.Fatalf("RxDrops() = %d, want 42", got)
		}
	})

	t.Run("two_successful_zero_samples_succeed", func(t *testing.T) {
		a := &AFPacketBackend{
			fd:    53,
			rxBuf: make([]byte, 2048),
			getStats: func(_ int) (unix.TpacketStats, error) {
				return unix.TpacketStats{Packets: 10, Drops: 0}, nil
			},
			recvmsg: func(_ int, _ []byte, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				return 0, 0, 0, nil, syscall.EAGAIN
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		if err := sink.Run(context.Background(), 10*time.Millisecond); err != nil {
			t.Fatalf("Sink.Run unexpected error: %v", err)
		}
		if got := sink.RxDrops(); got != 0 {
			t.Fatalf("RxDrops() = %d, want 0", got)
		}
	})
}

func TestLatencyQuantilesClampedWithinObservedExtrema20801(t *testing.T) {
	// 1. Singleton 101 ns sample: latBucket(101) reconstructs as 100 ns,
	// so every quantile must be clamped up to observed MinNs=101.
	var h latHist
	h.add(101)
	st := h.stats()
	if st.Count != 1 || st.MinNs != 101 || st.MaxNs != 101 {
		t.Fatalf("singleton extrema mismatch: %+v", st)
	}
	for name, ns := range map[string]int64{
		"P50Ns": st.P50Ns, "P95Ns": st.P95Ns, "P99Ns": st.P99Ns, "P999Ns": st.P999Ns,
	} {
		if ns != 101 {
			t.Fatalf("singleton 101ns %s = %d, want 101", name, ns)
		}
	}
	if st.Min != 101*time.Nanosecond || st.P50 != 101*time.Nanosecond ||
		st.P95 != 101*time.Nanosecond || st.P99 != 101*time.Nanosecond ||
		st.P999 != 101*time.Nanosecond || st.Max != 101*time.Nanosecond {
		t.Fatalf("singleton duration fields mismatch: %+v", st)
	}

	// 2. Linear-region control (0..63 ns).
	var lin latHist
	lin.add(17)
	lst := lin.stats()
	if lst.MinNs != 17 || lst.P50Ns != 17 || lst.MaxNs != 17 {
		t.Fatalf("linear singleton mismatch: %+v", lst)
	}

	// 3. Ordered multi-bucket distribution stays monotonic within [MinNs, MaxNs].
	var wide latHist
	for _, sample := range []int64{101, 250, 1001, 5003, 50007, 250009} {
		wide.add(sample)
	}
	wst := wide.stats()
	if !(wst.MinNs <= wst.P50Ns && wst.P50Ns <= wst.P95Ns && wst.P95Ns <= wst.P99Ns && wst.P99Ns <= wst.P999Ns && wst.P999Ns <= wst.MaxNs) {
		t.Fatalf("wide distribution quantiles out of [min,max] order: %+v", wst)
	}
}
