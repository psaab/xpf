package api

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestMPLSLFIBEntriesCountsDynamicLabelsAndMatchesHelp20359 pins #20359:
// xpf_mpls_lfib_entries counts both static and dynamic (LDP/BGP-LU) LFIB
// entries, and its HELP text explicitly documents dynamic labels rather than
// claiming only operator-installed entries.
func TestMPLSLFIBEntriesCountsDynamicLabelsAndMatchesHelp20359(t *testing.T) {
	c := &xpfCollector{}
	c.initUserspaceMPLSDescriptors()

	help := c.userspaceMPLSLFIBEntries.String()
	if !strings.Contains(help, "dynamic") {
		t.Fatalf("xpf_mpls_lfib_entries HELP must document dynamic labels: %s", help)
	}

	ch := make(chan prometheus.Metric, 32)
	c.emitUserspaceMPLS(ch, dpuserspace.ProcessStatus{
		MPLS: &dpuserspace.MplsStatusSnapshot{
			Enabled: true,
			Labels: []dpuserspace.MplsLabelCounterStatus{
				{
					InLabel: 16001,
					Action:  "swap",
					Source:  "ldp",
					Packets: 12,
					Bytes:   1200,
				},
			},
		},
	})
	close(ch)

	var found bool
	var gotVal float64
	for m := range ch {
		if descFQName(m.Desc().String()) != "xpf_mpls_lfib_entries" {
			continue
		}
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("metric Write: %v", err)
		}
		found = true
		gotVal = pb.GetGauge().GetValue()
	}
	if !found || gotVal != 1 {
		t.Fatalf("xpf_mpls_lfib_entries = (found=%v, val=%v), want (true, 1) for dynamic LDP label", found, gotVal)
	}
}
