package daemon

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
)

type pausableInterimPager19874 struct {
	page1Size    int
	page2Size    int
	starts       atomic.Int32
	page1Done    chan struct{}
	releasePage2 chan struct{}
	page2Done    chan struct{}
	page1Once    sync.Once
	page2Once    sync.Once
}

func (p *pausableInterimPager19874) EmitNATLogInterimPaged(onPage func([]dpuserspace.NATLogEventWire) error) (uint64, uint64, error) {
	p.starts.Add(1)
	makePage := func(offset, n int) []dpuserspace.NATLogEventWire {
		out := make([]dpuserspace.NATLogEventWire, 0, n)
		for i := 0; i < n; i++ {
			idx := offset + i
			out = append(out, dpuserspace.NATLogEventWire{
				Kind:         "block-active",
				PoolName:     "cgnat-ha",
				SubscriberIP: fmt.Sprintf("100.64.%d.%d", (idx>>8)&0xff, idx&0xff),
				ExternalIP:   "198.51.100.5",
				PortLow:      uint16(1024 + idx),
				PortHigh:     uint16(1024 + idx),
				TimestampNS:  1_765_750_000_000_000_000,
			})
		}
		return out
	}

	if err := onPage(makePage(0, p.page1Size)); err != nil {
		return uint64(p.page1Size), 0, err
	}
	p.page1Once.Do(func() { close(p.page1Done) })

	<-p.releasePage2

	if err := onPage(makePage(p.page1Size, p.page2Size)); err != nil {
		return uint64(p.page1Size), 0, err
	}
	p.page2Once.Do(func() { close(p.page2Done) })
	return uint64(p.page1Size + p.page2Size), 0, nil
}

// TestCGNATInterimExportDoesNotBlockHAReplicationAndSingleFlights19874 pins
// #19874: pausing an interim attribution export after page 1 must NOT block
// inbound PBA lease imports or outbound peer sync nudges, repeated interim
// ticks must NOT overlap, bounded 64-event batches must be preserved, and
// stopCGNAT must terminate cleanly.
func TestCGNATInterimExportDoesNotBlockHAReplicationAndSingleFlights19874(t *testing.T) {
	exp := flowexport.NewNATAttributionExporter("fw-ha", 1, 64)
	var delivered atomic.Int64
	exp.SetSyslogHook(func(string) {
		delivered.Add(1)
	})

	d := &Daemon{
		natAttrExporter: exp,
	}
	d.cgnatActivePools.Store(true)

	pager := &pausableInterimPager19874{
		page1Size:    100, // > 64-event batch size to exercise chunked flushing
		page2Size:    80,
		page1Done:    make(chan struct{}),
		releasePage2: make(chan struct{}),
		page2Done:    make(chan struct{}),
	}

	interimTick := make(chan time.Time)
	drainTick := make(chan time.Time)
	syncTick := make(chan time.Time)
	importDone := make(chan int, 1)
	nudgeDone := make(chan struct{}, 1)

	sendInterimTick := func(label string) {
		t.Helper()
		select {
		case interimTick <- time.Now():
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out sending %s interim tick", label)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d.startCGNATLoopsWithHooks(ctx, &cgnatLoopHooks{
		drainTick:   drainTick,
		interimTick: interimTick,
		syncTick:    syncTick,
		onImport: func(leases []dpuserspace.PBABlockSyncWire) {
			importDone <- len(leases)
		},
		onNudge: func() {
			nudgeDone <- struct{}{}
		},
		onInterim: func(ictx context.Context) {
			d.emitInterimNATLogsFromCtx(ictx, pager)
		},
	})

	d.cgnatMu.Lock()
	done := d.cgnatLoopDone
	d.cgnatMu.Unlock()

	ss := &cluster.SessionSync{}
	d.wirePBABlockLeaseCallbacks(ss)

	// Start interim pass and wait for page 1 to complete; pager now pauses before page 2.
	sendInterimTick("initial")
	select {
	case <-pager.page1Done:
	case <-time.After(2 * time.Second):
		t.Fatal("interim page 1 did not complete")
	}

	if got := delivered.Load(); got != 100 {
		t.Fatalf("delivered after page 1 = %d, want 100", got)
	}

	// Send repeated unbuffered interim ticks while page 1->2 is paused: each send
	// completes only once the select loop consumes and drops it via triggerInterim().
	sendInterimTick("duplicate-1")
	sendInterimTick("duplicate-2")

	// Queue BOTH an inbound PBA lease import AND an outbound peer sync nudge
	// while page 2 is still blocked. Both MUST advance before page 2 is released.
	ss.OnPBABlockLeasesReceived([]dpuserspace.PBABlockSyncWire{{
		PoolName:     "cgnat-ha",
		SubscriberIP: "100.64.0.1",
		ExternalIP:   "198.51.100.1",
		PortLow:      1024,
		PortHigh:     1087,
		Generation:   1,
		State:        1,
	}})
	d.nudgePBABlockLeaseSync()

	select {
	case n := <-importDone:
		if n != 1 {
			t.Fatalf("imported %d leases, want 1", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inbound PBA lease import stalled behind paused interim export (#19874)")
	}
	select {
	case <-nudgeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("outbound PBA sync nudge stalled behind paused interim export (#19874)")
	}

	if starts := pager.starts.Load(); starts != 1 {
		t.Fatalf("interim pager starts while in-flight = %d, want 1 (non-overlapping single-flight)", starts)
	}

	// Release page 2 and verify completion without drops.
	close(pager.releasePage2)
	select {
	case <-pager.page2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("interim page 2 did not complete after release")
	}
	if got := delivered.Load(); got != 180 {
		t.Fatalf("total delivered = %d, want 180", got)
	}
	if st := exp.Stats(); st.Dropped != 0 {
		t.Fatalf("exporter dropped %d events, want 0", st.Dropped)
	}

	// Clean shutdown terminates both HA loop and interim worker.
	d.stopCGNAT()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cgnatLoopDone did not close cleanly after stopCGNAT")
	}
}

// TestCGNATInterimShutdownCancelsMidPassCleanly19874 verifies that cancelling
// via stopCGNAT while an interim pass is paused between pages aborts page 2
// cleanly and closes cgnatLoopDone.
func TestCGNATInterimShutdownCancelsMidPassCleanly19874(t *testing.T) {
	exp := flowexport.NewNATAttributionExporter("fw-ha", 1, 64)
	var delivered atomic.Int64
	exp.SetSyslogHook(func(string) {
		delivered.Add(1)
	})

	d := &Daemon{
		natAttrExporter: exp,
	}
	d.cgnatActivePools.Store(true)

	pager := &pausableInterimPager19874{
		page1Size:    10,
		page2Size:    50,
		page1Done:    make(chan struct{}),
		releasePage2: make(chan struct{}),
		page2Done:    make(chan struct{}),
	}

	interimTick := make(chan time.Time)
	interimCtxCh := make(chan context.Context, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d.startCGNATLoopsWithHooks(ctx, &cgnatLoopHooks{
		drainTick:   make(chan time.Time),
		interimTick: interimTick,
		syncTick:    make(chan time.Time),
		onInterim: func(ictx context.Context) {
			interimCtxCh <- ictx
			d.emitInterimNATLogsFromCtx(ictx, pager)
		},
	})
	d.cgnatMu.Lock()
	done := d.cgnatLoopDone
	d.cgnatMu.Unlock()

	select {
	case interimTick <- time.Now():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out sending interim tick")
	}
	var ictx context.Context
	select {
	case ictx = <-interimCtxCh:
	case <-time.After(2 * time.Second):
		t.Fatal("onInterim did not capture worker context")
	}
	select {
	case <-pager.page1Done:
	case <-time.After(2 * time.Second):
		t.Fatal("page 1 did not finish")
	}

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		d.stopCGNAT()
	}()
	// Wait deterministically for stopCGNAT to cancel the worker context before
	// releasing the pager so page 2 is guaranteed to observe ctx.Done().
	select {
	case <-ictx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stopCGNAT did not cancel interim worker context")
	}
	close(pager.releasePage2)

	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("stopCGNAT did not complete cleanly")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cgnatLoopDone did not close after mid-pass cancellation")
	}
	if got := delivered.Load(); got != 10 {
		t.Fatalf("delivered = %d, want 10 (page 2 must abort on shutdown cancellation)", got)
	}
}
