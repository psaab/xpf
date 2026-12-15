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

func TestAFPacketOutgoingStreamCancelsAndCloses19830(t *testing.T) {
	tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
	validFrame := make([]byte, len(tmpl))
	stampPacketV4(validFrame, tmpl, 0, 0, 0x0a000001, 0x0a000002, 1234, 0, true)

	t.Run("indefinite_outgoing_cancels_promptly", func(t *testing.T) {
		var calls atomic.Uint64
		a := &AFPacketBackend{
			fd:         -1,
			rxBuf:      make([]byte, 2048),
			maxDiscard: 16,
			recvmsg: func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				calls.Add(1)
				n := copy(p, validFrame)
				return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_OUTGOING}, nil
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		start := time.Now()
		if err := sink.Run(context.Background(), 25*time.Millisecond); err != nil {
			t.Fatalf("sink.Run returned unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("sink.Run hung on PACKET_OUTGOING stream: %v", elapsed)
		}
		if calls.Load() == 0 {
			t.Fatal("expected recvmsg to be called")
		}
		if sink.Received() != 0 || sink.Valid() != 0 {
			t.Fatalf("outgoing frames must be discarded: recv=%d valid=%d", sink.Received(), sink.Valid())
		}
	})

	t.Run("indefinite_outgoing_close_does_not_deadlock", func(t *testing.T) {
		entered := make(chan struct{})
		var once atomic.Bool
		a := &AFPacketBackend{
			fd:         -1,
			rxBuf:      make([]byte, 2048),
			maxDiscard: 64,
			recvmsg: func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				if once.CompareAndSwap(false, true) {
					close(entered)
				}
				n := copy(p, validFrame)
				return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_OUTGOING}, nil
			},
			closeFD: func(_ int) error { return nil },
		}

		recvDone := make(chan error, 1)
		go func() {
			for {
				_, err := a.Recv(func([]byte, int64) {})
				if err != nil {
					recvDone <- err
					return
				}
			}
		}()

		<-entered
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- a.Close()
		}()

		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close returned error: %v", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Close deadlocked waiting for Recv on PACKET_OUTGOING stream")
		}

		select {
		case err := <-recvDone:
			if !errors.Is(err, syscall.EBADF) {
				t.Fatalf("Recv error after Close = %v, want EBADF", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Recv loop did not terminate after Close")
		}
	})

	t.Run("interleaved_inbound_among_outgoing_delivered_once", func(t *testing.T) {
		for _, outgoingBefore := range []int{5, 25} {
			var step atomic.Int64
			a := &AFPacketBackend{
				fd:         -1,
				rxBuf:      make([]byte, 2048),
				maxDiscard: 16,
				recvmsg: func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
					cur := int(step.Add(1))
					if cur == outgoingBefore+1 {
						n := copy(p, validFrame)
						return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_HOST}, nil
					}
					n := copy(p, validFrame)
					return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_OUTGOING}, nil
				},
				closeFD: func(_ int) error { return nil },
			}
			sink := NewSink(a)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			go func() {
				for sink.Valid() < 1 && ctx.Err() == nil {
					time.Sleep(time.Millisecond)
				}
				cancel()
			}()
			if err := sink.Run(ctx, 0); err != nil {
				t.Fatalf("outgoingBefore=%d: sink.Run failed: %v", outgoingBefore, err)
			}
			_ = a.Close()
			if sink.Valid() != 1 || sink.Received() != 1 {
				t.Fatalf("outgoingBefore=%d: recv=%d valid=%d want 1, 1", outgoingBefore, sink.Received(), sink.Valid())
			}
		}
	})
}

func TestAFPacketRecvErrorClassification19831(t *testing.T) {
	tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
	validFrame := make([]byte, len(tmpl))
	stampPacketV4(validFrame, tmpl, 0, 0, 0x0a000001, 0x0a000002, 1234, 0, true)

	t.Run("transient_errors_then_valid_frame_succeeds", func(t *testing.T) {
		var step atomic.Int32
		a := &AFPacketBackend{
			fd:         -1,
			rxBuf:      make([]byte, 2048),
			maxDiscard: 8,
			recvmsg: func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				switch step.Add(1) {
				case 1:
					return 0, 0, 0, nil, syscall.EAGAIN
				case 2:
					return 0, 0, 0, nil, syscall.ETIMEDOUT
				case 3:
					return 0, 0, 0, nil, syscall.EINTR
				case 4:
					n := copy(p, validFrame)
					return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_HOST}, nil
				default:
					return 0, 0, 0, nil, syscall.EAGAIN
				}
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		go func() {
			for sink.Valid() < 1 && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			cancel()
		}()
		if err := sink.Run(ctx, 0); err != nil {
			t.Fatalf("expected transient errors to be retried cleanly, got err=%v", err)
		}
		if sink.Valid() != 1 {
			t.Fatalf("valid=%d want 1", sink.Valid())
		}
	})

	t.Run("permanent_error_stops_sink_and_preserves_partial_count", func(t *testing.T) {
		var step atomic.Int32
		a := &AFPacketBackend{
			fd:         -1,
			rxBuf:      make([]byte, 2048),
			maxDiscard: 8,
			recvmsg: func(_ int, p, _ []byte, _ int) (int, int, int, unix.Sockaddr, error) {
				switch step.Add(1) {
				case 1:
					n := copy(p, validFrame)
					return n, 0, 0, &unix.SockaddrLinklayer{Pkttype: unix.PACKET_HOST}, nil
				default:
					return 0, 0, 0, nil, syscall.ENETDOWN
				}
			},
			closeFD: func(_ int) error { return nil },
		}
		defer a.Close()

		sink := NewSink(a)
		err := sink.Run(context.Background(), time.Second)
		if !errors.Is(err, syscall.ENETDOWN) {
			t.Fatalf("sink.Run err=%v want ENETDOWN", err)
		}
		if sink.Valid() != 1 || sink.Received() != 1 {
			t.Fatalf("partial counts lost: recv=%d valid=%d want 1, 1", sink.Received(), sink.Valid())
		}
	})
}
