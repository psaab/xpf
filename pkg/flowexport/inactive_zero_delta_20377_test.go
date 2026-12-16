package flowexport

import (
	"testing"
	"time"
)

// TestInactiveFinalSuppressedAfterCoveringActiveInterim20377 verifies that
// once an active-timeout interim has already exported all packets/bytes of a
// flow, a subsequent inactive-timeout expiry with zero additional traffic
// suppresses the duplicate 0-packet/0-octet record while still removing the
// live flow and storing the idle marker (#20377). Controls verify that a
// first zero-volume export (no prior interim) and a non-zero post-interim
// inactive remainder are still emitted.
func TestInactiveFinalSuppressedAfterCoveringActiveInterim20377(t *testing.T) {
	t.Run("covering active interim suppresses zero-delta inactive final", func(t *testing.T) {
		tr := NewFlowTracker(60*time.Second, 15*time.Second)
		start := time.Unix(1_700_000_000, 0)
		key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 40000, DstPort: 443, Protocol: 6}
		tr.TrackFlowOpenSimple(key, start)
		tr.TouchBidirectional(key, start.Add(55*time.Second), 50, 5000, 25, 2500)

		interimAt := start.Add(61 * time.Second)
		interim := tr.CollectDueExports(interimAt)
		if len(interim) != 1 || interim[0].Packets != 50 || interim[0].RevPackets != 25 {
			t.Fatalf("active interim = %+v, want 1 record with 50/25 pkts", interim)
		}

		// No traffic after +55s; at +71s (>= 15s idle) inactive expiry runs.
		// All four deltas are 0 and priorExport is true -> must suppress.
		idleAt := start.Add(71 * time.Second)
		idle := tr.CollectDueExports(idleAt)
		if len(idle) != 0 {
			t.Fatalf("inactive expiry after covering active interim emitted %d zero-delta record(s): %+v (#20377)", len(idle), idle)
		}
		if tr.Len() != 0 {
			t.Fatalf("live tracker len = %d, want 0 after inactive expiry", tr.Len())
		}
		if !tr.Has(key) {
			t.Fatal("idle marker was not retained after suppressed inactive final")
		}
		base, tracked := tr.CloseWithBaseline(key)
		if !tracked || !base.PriorExport || base.Packets != 50 || base.Bytes != 5000 || base.RevPackets != 25 || base.RevBytes != 2500 {
			t.Fatalf("CloseWithBaseline after suppressed inactive final = (tracked=%v, %+v), want tracked=true PriorExport=true 50/5000/25/2500", tracked, base)
		}
		if !base.LastExport.Equal(interimAt.Round(0)) {
			t.Fatalf("idle marker LastExport = %v, want covering interim time %v", base.LastExport, interimAt.Round(0))
		}
	})

	t.Run("first zero-volume inactive export without prior interim is preserved", func(t *testing.T) {
		tr := NewFlowTracker(60*time.Second, 15*time.Second)
		start := time.Unix(1_700_000_000, 0)
		key := FlowKey{SrcIP: "10.0.0.3", DstIP: "10.0.0.4", SrcPort: 40001, DstPort: 53, Protocol: 17}
		tr.TrackFlowOpenSimple(key, start)

		idle := tr.CollectDueExports(start.Add(16 * time.Second))
		if len(idle) != 1 {
			t.Fatalf("first inactive export (no prior interim) emitted %d records, want 1", len(idle))
		}
		if idle[0].FlowEndReason != FlowEndReasonIdle || idle[0].FirewallEvent != FirewallEventFlowDeleted {
			t.Fatalf("unexpected end/event metadata on first inactive export: %+v", idle[0])
		}
	})

	t.Run("non-zero post-interim inactive remainder is still emitted", func(t *testing.T) {
		tr := NewFlowTracker(60*time.Second, 15*time.Second)
		start := time.Unix(1_700_000_000, 0)
		key := FlowKey{SrcIP: "10.0.0.5", DstIP: "10.0.0.6", SrcPort: 40002, DstPort: 443, Protocol: 6}
		tr.TrackFlowOpenSimple(key, start)
		tr.TouchBidirectional(key, start.Add(55*time.Second), 50, 5000, 25, 2500)
		if due := tr.CollectDueExports(start.Add(61 * time.Second)); len(due) != 1 {
			t.Fatalf("interim = %d, want 1", len(due))
		}
		tr.TouchBidirectional(key, start.Add(65*time.Second), 55, 5500, 27, 2700)
		idle := tr.CollectDueExports(start.Add(81 * time.Second))
		if len(idle) != 1 || idle[0].Packets != 5 || idle[0].RevPackets != 2 {
			t.Fatalf("post-interim non-zero inactive final = %+v, want 1 record with 5/2 pkts", idle)
		}
	})
}
