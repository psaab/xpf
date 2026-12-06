package format

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestFormatStatusNeighborRetryCrossUMEMCopies19537(t *testing.T) {
	status := userspace.ProcessStatus{
		Bindings: []userspace.BindingStatus{
			{Slot: 0, CopyTXPackets: 4, NeighborRetryCrossUMEMCopies: 2},
			{Slot: 1, CopyTXPackets: 6, NeighborRetryCrossUMEMCopies: 5},
		},
	}
	out := FormatStatusSummary(status)
	if !strings.Contains(out, "Cross-UMEM neigh retries:  7\n") {
		t.Fatalf("FormatStatusSummary missing aggregated Cross-UMEM neigh retries:\n%s", out)
	}

	zeroStatus := userspace.ProcessStatus{
		Bindings: []userspace.BindingStatus{
			{Slot: 0, CopyTXPackets: 4, NeighborRetryCrossUMEMCopies: 0},
		},
	}
	zeroOut := FormatStatusSummary(zeroStatus)
	if strings.Contains(zeroOut, "Cross-UMEM neigh retries:") {
		t.Fatalf("FormatStatusSummary should omit Cross-UMEM neigh retries when zero:\n%s", zeroOut)
	}
}
