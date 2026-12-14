package flowexport

import (
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/logging"
)

// TestAbsorbSampledIntoQuiescesOldDueCollection_19705 pins #19705: once
// AbsorbSampledInto snapshots baselines for handoff to a replacement exporter,
// any subsequent due-export tick on the old exporter must return nil so the
// same unreported bytes cannot be emitted by both generations (for both active
// and inactive flows).
func TestAbsorbSampledIntoQuiescesOldDueCollection_19705(t *testing.T) {
	t0 := time.Unix(1_730_000_000, 0)
	mkExporter := func() *IPFIXExporter {
		e := &IPFIXExporter{
			cfg:         &ExportConfig{FlowActiveTimeout: 10 * time.Second, FlowInactiveTimeout: 15 * time.Second},
			sourceID:    1,
			templateSet: encodeIPFIXTemplateSetDir(false),
		}
		e.tracker = NewFlowTracker(10*time.Second, 15*time.Second)
		return e
	}

	oldE := mkExporter()
	newE := mkExporter()

	activeKey := FlowKey{SrcIP: "10.0.0.1", DstIP: "198.51.100.1", SrcPort: 40001, DstPort: 443, Protocol: 6}
	idleKey := FlowKey{SrcIP: "10.0.0.2", DstIP: "198.51.100.2", SrcPort: 40002, DstPort: 443, Protocol: 6}

	oldE.TrackFlowOpenRecord(activeKey, t0, FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(198, 51, 100, 1),
		SrcPort: 40001, DstPort: 443, Protocol: 6, StartTime: t0,
	})
	oldE.TrackFlowOpenRecord(idleKey, t0, FlowRecord{
		SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(198, 51, 100, 2),
		SrcPort: 40002, DstPort: 443, Protocol: 6, StartTime: t0,
	})

	// Feed 100 unreported bytes to activeKey (recent activity) and 200 to idleKey (no recent activity).
	oldE.TouchFlowBidirectional(activeKey, t0.Add(9*time.Second), 1, 100, 0, 0)
	oldE.TouchFlowBidirectional(idleKey, t0, 2, 200, 0, 0)

	// Hand off state from oldE -> newE before retiring oldE.
	oldE.AbsorbSampledInto(newE)

	// Simulate an old-generation Run tick landing in the carry->retire window
	// when BOTH activeKey (active timeout 10s) and idleKey (inactive 15s) are due.
	dueTime := t0.Add(20 * time.Second)
	if oldDue := oldE.CollectDueExports(dueTime); len(oldDue) != 0 {
		t.Fatalf("quiesced old exporter emitted %d due records after AbsorbSampledInto, want 0 (%+v)", len(oldDue), oldDue)
	}

	// Replacement exporter collects the due records exactly once.
	newDue := newE.CollectDueExports(dueTime)
	var activeBytes, idleBytes uint64
	for _, r := range newDue {
		if r.SrcPort == 40001 {
			activeBytes += r.Bytes
		} else if r.SrcPort == 40002 {
			idleBytes += r.Bytes
		}
	}
	if activeBytes != 100 || idleBytes != 200 {
		t.Fatalf("new exporter due bytes: active=%d (want 100), idle=%d (want 200)", activeBytes, idleBytes)
	}

	// Final close with lifetime totals (150 for active, 200 for idle) must export
	// only the 50-byte post-interim remainder for active and suppress 0-remainder idle.
	sAct, baseAct := newE.CloseFlowOrSample(activeKey, nil)
	if !sAct {
		t.Fatal("activeKey not tracked in newE")
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Time: dueTime.Add(time.Second), Type: "SESSION_CLOSE", ProtocolNum: 6,
		SessionPkts: 2, SessionBytes: 150,
	}, SessionCloseData{
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(198, 51, 100, 1),
		SrcPort: 40001, DstPort: 443, Protocol: 6,
	}, baseAct)

	sIdle, baseIdle := newE.CloseFlowOrSample(idleKey, nil)
	if !sIdle {
		t.Fatal("idleKey idle marker missing in newE")
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Time: dueTime.Add(time.Second), Type: "SESSION_CLOSE", ProtocolNum: 6,
		SessionPkts: 2, SessionBytes: 200,
	}, SessionCloseData{
		SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(198, 51, 100, 2),
		SrcPort: 40002, DstPort: 443, Protocol: 6,
	}, baseIdle)

	v4, _ := newE.batch.drain()
	var totalActive, totalIdle uint64
	for _, r := range v4 {
		if r.SrcPort == 40001 {
			totalActive += r.Bytes
		} else if r.SrcPort == 40002 {
			totalIdle += r.Bytes
		}
	}
	if totalActive != 150 {
		t.Fatalf("total exported bytes for active flow = %d, want exact lifetime 150", totalActive)
	}
	if totalIdle != 200 {
		t.Fatalf("total exported bytes for idle flow = %d, want exact lifetime 200", totalIdle)
	}
}
