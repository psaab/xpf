package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/monitoriface"
)

// TestSingleInterfaceMonitorRendersUnavailableAndResetsBaseline20639 verifies #20639:
// after a good frame, two absent-device ticks must render explicit unavailable
// frames and clear prev/baseline so recovery establishes a fresh baseline with
// no stale deltas from the previous device incarnation.
func TestSingleInterfaceMonitorRendersUnavailableAndResetsBaseline20639(t *testing.T) {
	t0 := time.Now().Add(-4 * time.Second)
	ticks := []struct {
		snap monitoriface.Snapshot
		err  error
	}{
		{
			snap: monitoriface.Snapshot{
				KernelName: "ge-0-0-0",
				RxPkts:     1000, TxPkts: 500,
				RxBytes: 64000, TxBytes: 32000,
				Timestamp: t0,
			},
		},
		{err: errors.New("interface ge-0-0-0: no such network interface")},
		{err: errors.New("interface ge-0-0-0: no such network interface")},
		{
			snap: monitoriface.Snapshot{
				KernelName: "ge-0-0-0",
				RxPkts:     5000, TxPkts: 2500,
				RxBytes: 320000, TxBytes: 160000,
				Timestamp: t0.Add(3 * time.Second),
			},
		},
	}

	var (
		prev          *monitoriface.Snapshot
		baseline      *monitoriface.Snapshot
		trackedKernel = "ge-0-0-0"
		deviceNote    = ""
		call          = 0
	)
	renderTick := func() string {
		idx := call
		call++
		var buf bytes.Buffer
		renderSingleMonitorFrame(
			&buf,
			"fw",
			"ge-0/0/0",
			func(string) string { return "ge-0-0-0" },
			func(string) (monitoriface.Snapshot, error) {
				return ticks[idx].snap, ticks[idx].err
			},
			&trackedKernel,
			&deviceNote,
			&prev,
			&baseline,
			t0,
		)
		return buf.String()
	}

	// Tick 0: initial good frame.
	frame0 := renderTick()
	if !strings.Contains(frame0, "64000") || strings.Contains(frame0, "not available") {
		t.Fatalf("initial good frame unexpected:\n%s", frame0)
	}
	if prev == nil || baseline == nil {
		t.Fatal("initial good frame did not populate prev and baseline")
	}

	// Tick 1 & 2: device disappeared -> explicit unavailable frame, prev/baseline invalidated.
	for i := 1; i <= 2; i++ {
		frame := renderTick()
		if !strings.Contains(frame, "interface ge-0/0/0: not available") {
			t.Fatalf("absent tick %d did not render unavailable frame:\n%s", i, frame)
		}
		if strings.Contains(frame, "64000") {
			t.Fatalf("absent tick %d leaked stale pre-removal counter:\n%s", i, frame)
		}
		if prev != nil || baseline != nil {
			t.Fatalf("absent tick %d must invalidate prev/baseline, got prev=%v baseline=%v", i, prev, baseline)
		}
	}

	// Tick 3: device recovered -> fresh baseline (5000 pkts / 320000 bytes), zero delta vs baseline.
	frame3 := renderTick()
	if strings.Contains(frame3, "not available") {
		t.Fatalf("recovered frame still says not available:\n%s", frame3)
	}
	if baseline == nil || baseline.RxPkts != 5000 || baseline.RxBytes != 320000 {
		t.Fatalf("recovered baseline = %+v, want fresh 5000 pkts / 320000 bytes", baseline)
	}
	// Delta against old 1000-pkt baseline would be [4000]; fresh baseline must show [0].
	if strings.Contains(frame3, "[4000]") || strings.Contains(frame3, "[256000]") {
		t.Fatalf("recovered frame computed stale cross-incarnation delta:\n%s", frame3)
	}
}
