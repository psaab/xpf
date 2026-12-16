package daemon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
)

type fakeNATLogDrainer20019 struct {
	remaining int
	emitted   uint64
	dropped   uint64
	calls     int
	lastMax   uint32
}

func (f *fakeNATLogDrainer20019) DrainNATLogs(max uint32) ([]dpuserspace.NATLogEventWire, uint64, uint64, error) {
	f.calls++
	f.lastMax = max
	n := f.remaining
	if int(max) < n {
		n = int(max)
	}
	f.remaining -= n
	out := make([]dpuserspace.NATLogEventWire, n)
	for i := range out {
		out[i] = dpuserspace.NATLogEventWire{
			Kind:         "block-alloc",
			PoolName:     "cgnat-pool",
			SubscriberIP: "100.64.0.10",
			ExternalIP:   "198.51.100.10",
			PortLow:      1024,
			PortHigh:     1087,
		}
	}
	return out, f.emitted, f.dropped, nil
}

// TestDrainAndExportNATLogsPagesWorkConservinglyAndSurfacesDrops20019 pins
// #20019:
//  1. A backlog > 512 drains across multiple 512-event pages in one tick until
//     a short page terminates the loop.
//  2. Huge bursts respect natLogDrainMaxPagesPerTick per tick so control IPC is
//     never monopolized, and subsequent ticks drain the remainder cleanly.
//  3. Dataplane emitted and dropped totals returned by DrainNATLogs are
//     recorded and surfaced via NATAttributionStats (even on a 0-event page).
//  4. A nil exporter does not drain and discard events from the dataplane ring.
func TestDrainAndExportNATLogsPagesWorkConservinglyAndSurfacesDrops20019(t *testing.T) {
	t.Run("drains_full_pages_to_short_page_and_surfaces_totals", func(t *testing.T) {
		const total = 3*int(natLogDrainPageSize) + 137
		exp := flowexport.NewNATAttributionExporter("fw01", 1, 16384)
		var received atomic.Int64
		exp.SetSyslogHook(func(string) { received.Add(1) })

		ctx, cancel := context.WithCancel(context.Background())
		go exp.Run(ctx)
		t.Cleanup(func() {
			cancel()
			<-exp.Done()
			exp.Close()
		})

		d := &Daemon{natAttrExporter: exp}
		drainer := &fakeNATLogDrainer20019{
			remaining: total,
			emitted:   uint64(total + 42),
			dropped:   42,
		}

		d.drainAndExportNATLogsFrom(drainer)
		if drainer.calls != 4 {
			t.Fatalf("DrainNATLogs calls = %d, want 4 (3 full pages + 1 short page)", drainer.calls)
		}
		if drainer.remaining != 0 {
			t.Fatalf("remaining backlog = %d, want 0", drainer.remaining)
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && received.Load() < int64(total) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := received.Load(); got != int64(total) {
			t.Fatalf("exported events = %d, want %d", got, total)
		}

		st := d.NATAttributionStats()
		if st == nil {
			t.Fatal("NATAttributionStats returned nil")
		}
		if st.DataplaneEmitted != uint64(total+42) || st.DataplaneDropped != 42 {
			t.Fatalf("dataplane totals = (emitted=%d, dropped=%d), want (%d, 42)",
				st.DataplaneEmitted, st.DataplaneDropped, total+42)
		}
		if st.Dropped != 0 {
			t.Fatalf("exporter queue Dropped = %d, want 0", st.Dropped)
		}
	})

	t.Run("per_tick_page_budget_bounds_work_and_drains_on_next_tick", func(t *testing.T) {
		const burst = 20 * int(natLogDrainPageSize)
		exp := flowexport.NewNATAttributionExporter("fw01", 1, 16384)
		var received atomic.Int64
		exp.SetSyslogHook(func(string) { received.Add(1) })

		ctx, cancel := context.WithCancel(context.Background())
		go exp.Run(ctx)
		t.Cleanup(func() {
			cancel()
			<-exp.Done()
			exp.Close()
		})

		d := &Daemon{natAttrExporter: exp}
		drainer := &fakeNATLogDrainer20019{remaining: burst, emitted: uint64(burst)}

		d.drainAndExportNATLogsFrom(drainer)
		if drainer.calls != natLogDrainMaxPagesPerTick {
			t.Fatalf("tick 1 calls = %d, want capped at %d", drainer.calls, natLogDrainMaxPagesPerTick)
		}
		wantRem := burst - natLogDrainMaxPagesPerTick*int(natLogDrainPageSize)
		if drainer.remaining != wantRem {
			t.Fatalf("tick 1 remaining = %d, want %d", drainer.remaining, wantRem)
		}

		// Tick 2 drains the remaining 4 full pages + 1 empty short page.
		d.drainAndExportNATLogsFrom(drainer)
		if drainer.remaining != 0 {
			t.Fatalf("tick 2 remaining = %d, want 0", drainer.remaining)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && received.Load() < int64(burst) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := received.Load(); got != int64(burst) {
			t.Fatalf("total exported events across 2 ticks = %d, want %d", got, burst)
		}
	})

	t.Run("zero_event_page_still_records_drops_and_nil_exporter_does_not_drain", func(t *testing.T) {
		dNil := &Daemon{}
		drainerNil := &fakeNATLogDrainer20019{remaining: 100}
		dNil.drainAndExportNATLogsFrom(drainerNil)
		if drainerNil.calls != 0 || drainerNil.remaining != 100 {
			t.Fatalf("nil exporter drained dataplane ring: calls=%d remaining=%d", drainerNil.calls, drainerNil.remaining)
		}

		exp := flowexport.NewNATAttributionExporter("fw01", 1, 64)
		t.Cleanup(exp.Close)
		d := &Daemon{natAttrExporter: exp}
		drainerEmpty := &fakeNATLogDrainer20019{remaining: 0, emitted: 500, dropped: 17}
		d.drainAndExportNATLogsFrom(drainerEmpty)
		if st := d.NATAttributionStats(); st == nil || st.DataplaneEmitted != 500 || st.DataplaneDropped != 17 {
			t.Fatalf("zero-event page failed to record dataplane totals: %+v", st)
		}
	})

	t.Run("stops_paging_early_when_exporter_queue_saturates", func(t *testing.T) {
		// Exporter queue holds 64 events and has no consumer running: page 1
		// (512 events) saturates the queue, so drainAndExportNATLogsFrom must
		// stop after page 1 instead of draining subsequent pages onto the floor.
		exp := flowexport.NewNATAttributionExporter("fw01", 1, 64)
		t.Cleanup(exp.Close)
		d := &Daemon{natAttrExporter: exp}
		drainer := &fakeNATLogDrainer20019{remaining: 4 * int(natLogDrainPageSize), emitted: 2048}

		d.drainAndExportNATLogsFrom(drainer)
		if drainer.calls != 1 {
			t.Fatalf("DrainNATLogs calls after queue saturation = %d, want 1", drainer.calls)
		}
		if drainer.remaining != 3*int(natLogDrainPageSize) {
			t.Fatalf("remaining backlog = %d, want %d left in dataplane ring", drainer.remaining, 3*int(natLogDrainPageSize))
		}
		if st := d.NATAttributionStats(); st == nil || st.Dropped == 0 {
			t.Fatalf("expected non-zero queue Dropped counter, got %+v", st)
		}
	})
}
