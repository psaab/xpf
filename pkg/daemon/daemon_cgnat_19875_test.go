package daemon

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type recordingPBAImporter struct {
	calls []struct {
		leases     []dpuserspace.PBABlockSyncWire
		receivedAt time.Time
	}
}

func (r *recordingPBAImporter) PBAImportSyncLeasesAt(records []dpuserspace.PBABlockSyncWire, receivedAt time.Time) (uint64, error) {
	cp := make([]dpuserspace.PBABlockSyncWire, len(records))
	copy(cp, records)
	r.calls = append(r.calls, struct {
		leases     []dpuserspace.PBABlockSyncWire
		receivedAt time.Time
	}{leases: cp, receivedAt: receivedAt})
	return uint64(len(records)), nil
}

func TestDaemonPBAQueueCarriesMonotonicReceiptTimestamp19875(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)
	now := t0
	d := &Daemon{
		cgnatNowFn: func() time.Time { return now },
	}
	ss := &cluster.SessionSync{}
	d.wirePBABlockLeaseCallbacks(ss)

	// Queue first snapshot at t0.
	ss.OnPBABlockLeasesReceived([]dpuserspace.PBABlockSyncWire{{
		PoolName:            "cgnat",
		SubscriberIP:        "100.64.0.1",
		ExternalIP:          "198.51.100.1",
		PortLow:             1024,
		PortHigh:            1087,
		Generation:          1,
		State:               2,
		RemainingHoldDownNS: uint64((2 * time.Second).Nanoseconds()),
	}})

	// Coalesce newer snapshot at t0 + 1s (newest full snapshot + receipt time wins).
	t1 := t0.Add(1 * time.Second)
	now = t1
	ss.OnPBABlockLeasesReceived([]dpuserspace.PBABlockSyncWire{{
		PoolName:            "cgnat",
		SubscriberIP:        "100.64.0.2",
		ExternalIP:          "198.51.100.1",
		PortLow:             1088,
		PortHigh:            1151,
		Generation:          2,
		State:               2,
		RemainingHoldDownNS: uint64((5 * time.Second).Nanoseconds()),
	}})

	// Advance clock by 3s before consumer drains pbaImportCh.
	now = t1.Add(3 * time.Second)
	importCh, _ := d.ensureCGNATChannels()
	batch := <-importCh
	rec := &recordingPBAImporter{}
	d.applyIncomingPBABlockLeasesTo(rec, batch)

	if len(rec.calls) != 1 {
		t.Fatalf("expected 1 import call, got %d", len(rec.calls))
	}
	if !rec.calls[0].receivedAt.Equal(t1) {
		t.Fatalf("receivedAt = %v, want %v (must preserve queue receipt time, not dequeue time %v)",
			rec.calls[0].receivedAt, t1, now)
	}
	if len(rec.calls[0].leases) != 1 || rec.calls[0].leases[0].Generation != 2 {
		t.Fatalf("unexpected coalesced leases: %+v", rec.calls[0].leases)
	}

	// Empty authoritative snapshot also preserves receipt time.
	t2 := now
	ss.OnPBABlockLeasesReceived(nil)
	now = t2.Add(2 * time.Second)
	emptyBatch := <-importCh
	d.applyIncomingPBABlockLeasesTo(rec, emptyBatch)
	if len(rec.calls) != 2 || len(rec.calls[1].leases) != 0 || !rec.calls[1].receivedAt.Equal(t2) {
		t.Fatalf("unexpected empty batch delivery: %+v", rec.calls[1])
	}
}
