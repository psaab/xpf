package monitoriface

import (
	"bytes"
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestMonitorIfaceNeighborRetryCrossUMEMCopies19537(t *testing.T) {
	status := dpuserspace.ProcessStatus{
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface:                    "ge-0-0-1",
				CopyTXPackets:                10,
				NeighborRetryCrossUMEMCopies: 3,
			},
			{
				Interface:                    "ge-0-0-1",
				CopyTXPackets:                7,
				NeighborRetryCrossUMEMCopies: 4,
			},
			{
				Interface:                    "ge-0-0-2",
				CopyTXPackets:                99,
				NeighborRetryCrossUMEMCopies: 50,
			},
		},
	}

	agg := AggregateUserspaceSnapshot("ge-0-0-1", status)
	if agg == nil {
		t.Fatal("AggregateUserspaceSnapshot returned nil")
	}
	if agg.CopyTXPackets != 17 {
		t.Fatalf("CopyTXPackets = %d, want 17", agg.CopyTXPackets)
	}
	if agg.NeighborRetryCrossUMEMCopies != 7 {
		t.Fatalf("NeighborRetryCrossUMEMCopies = %d, want 7", agg.NeighborRetryCrossUMEMCopies)
	}

	start := time.Now().Add(-2 * time.Second)
	baseline := &Snapshot{
		Timestamp: start,
		Userspace: &UserspaceSnapshot{
			Bindings:                     2,
			CopyTXPackets:                11,
			NeighborRetryCrossUMEMCopies: 2,
		},
	}
	current := &Snapshot{
		Timestamp: start.Add(time.Second),
		Userspace: agg,
	}

	var buf bytes.Buffer
	RenderSingleInterface(&buf, "host", "ge-0/0/1", "ge-0-0-1", current, baseline, baseline, start, "")
	out := buf.String()
	var found string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Cross-UMEM retries:") {
			found = line
			break
		}
	}
	if found == "" {
		t.Fatalf("RenderSingleInterface missing Cross-UMEM retries line:\n%s", out)
	}
	if !strings.Contains(found, "7") || !strings.Contains(found, "[5]") {
		t.Fatalf("Cross-UMEM retries line = %q, want total 7 and delta [5]", found)
	}
}
