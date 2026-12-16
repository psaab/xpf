package daemon

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/flowexport"
)

// TestStopCGNATJoinsExporterFinalFlushBeforeClose20417 verifies that
// stopCGNAT waits for NATAttributionExporter.Run's final drain to finish
// before closing collector sockets (delivering queued final records), and
// still honors the bounded shutdown budget when the final flush blocks
// (#20417).
func TestStopCGNATJoinsExporterFinalFlushBeforeClose20417(t *testing.T) {
	t.Run("final flush delivers on open UDP socket before stopCGNAT closes", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp4: %v", err)
		}
		defer pc.Close()

		exp := flowexport.NewNATAttributionExporter("fw-20417", flowexport.NATLogDefaultObservationDomainID, 64)
		exp.SetCollectorsSync(nil, []string{pc.LocalAddr().String()})

		// Gate inside syslogHook holds Run's final flush open until the test
		// proves stopCGNAT is still waiting (not prematurely closing sockets).
		flushEntered := make(chan struct{}, 1)
		releaseFlush := make(chan struct{})
		var hookCalls atomic.Int32
		exp.SetSyslogHook(func(string) {
			if hookCalls.Add(1) == 1 {
				select {
				case flushEntered <- struct{}{}:
				default:
				}
				<-releaseFlush
			}
		})

		d := &Daemon{natAttrExporter: exp}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.startCGNATLoopsWithHooks(ctx, &cgnatLoopHooks{
			drainTick:   make(chan time.Time),
			interimTick: make(chan time.Time),
			syncTick:    make(chan time.Time),
		})

		// Queue an event (Run's 250ms ticker has not flushed it yet) and stop
		// immediately so cancellation drives Run's final drain path.
		ev := flowexport.NATAttributionEvent{
			Kind:         "block-alloc",
			PoolName:     "cgnat",
			SubscriberIP: netip.MustParseAddr("100.64.0.1"),
			ExternalIP:   netip.MustParseAddr("198.51.100.1"),
			PortLow:      1024,
			PortHigh:     2047,
			Timestamp:    time.Now().UTC(),
		}
		if !exp.Enqueue(ev) {
			t.Fatal("Enqueue failed")
		}

		stopDone := make(chan struct{})
		go func() {
			d.stopCGNAT()
			close(stopDone)
		}()

		select {
		case <-flushEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("exporter Run did not enter final flush")
		}

		// While final flush is blocked, stopCGNAT must NOT have returned or
		// closed the exporter's UDP socket.
		select {
		case <-stopDone:
			t.Fatal("stopCGNAT returned and closed sockets before exporter final flush completed (#20417)")
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseFlush)
		select {
		case <-stopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("stopCGNAT did not complete after final flush released")
		}

		// Verify the UDP datagram actually arrived on the collector socket.
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 2048)
		n, _, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			t.Fatalf("collector UDP socket did not receive final-flush record: n=%d err=%v (#20417)", n, err)
		}
		if got := exp.Stats().SentSyslog; got != 1 {
			t.Fatalf("SentSyslog = %d, want 1", got)
		}
	})

	t.Run("blocked final flush respects bounded shutdown budget", func(t *testing.T) {
		prevBudget := cgnatStopJoinBudget
		cgnatStopJoinBudget = 80 * time.Millisecond
		t.Cleanup(func() { cgnatStopJoinBudget = prevBudget })

		exp := flowexport.NewNATAttributionExporter("fw-20417-timeout", flowexport.NATLogDefaultObservationDomainID, 16)
		blockCh := make(chan struct{})
		t.Cleanup(func() { close(blockCh) })
		exp.SetSyslogHook(func(string) {
			<-blockCh
		})

		d := &Daemon{natAttrExporter: exp}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.startCGNATLoopsWithHooks(ctx, &cgnatLoopHooks{
			drainTick:   make(chan time.Time),
			interimTick: make(chan time.Time),
			syncTick:    make(chan time.Time),
		})
		exp.Enqueue(flowexport.NATAttributionEvent{
			Kind:      "block-alloc",
			PoolName:  "cgnat",
			Timestamp: time.Now().UTC(),
		})

		start := time.Now()
		d.stopCGNAT()
		elapsed := time.Since(start)
		if elapsed < 50*time.Millisecond || elapsed > time.Second {
			t.Fatalf("stopCGNAT timeout elapsed = %v, want bounded near 80ms (#20417)", elapsed)
		}
	})
}
