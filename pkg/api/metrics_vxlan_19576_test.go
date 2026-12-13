package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestCollectUserspaceVxlanStats19576(t *testing.T) {
	c := newCollector(nil)
	ch := make(chan prometheus.Metric, 32)
	c.collectUserspaceVxlanStats(ch, &dpuserspace.ProcessStatus{
		VxlanStats: &dpuserspace.VxlanStatsStatus{
			EncapPackets:         100,
			EncapBytes:           12000,
			DecapPackets:         95,
			DecapBytes:           11400,
			HeadEndReplications:  12,
			SplitHorizonDropped:  2,
			InvalidHeaderDropped: 1,
			UnknownVNIDropped:    3,
			UnderlayMissDropped:  4,
			HAInactiveDropped:    5,
			PMTUExceeded:         6,
			PMTUICMPSent:         7,
			FrameTooLargeDropped: 8,
			ActiveVteps:          4,
			EVPNRemoteMACs:       15,
		},
	})
	close(ch)
	count := 0
	for range ch {
		count++
	}
	// 8 single metrics + 7 bounded drop reasons = 15 metrics.
	if count != 15 {
		t.Fatalf("expected 15 VXLAN Prometheus metrics, got %d", count)
	}
}
