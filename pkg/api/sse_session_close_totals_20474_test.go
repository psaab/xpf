package api

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/logging"
)

// TestSSEFormatLogMessageSessionCloseBidirectionalTotals20474 pins #20474 on
// the REST/SSE message formatter: asymmetric SESSION_CLOSE records report
// saturating bidirectional pkts=/bytes= totals rather than forward-only counts.
func TestSSEFormatLogMessageSessionCloseBidirectionalTotals20474(t *testing.T) {
	rec := logging.EventRecord{
		Type:            "SESSION_CLOSE",
		SrcAddr:         "10.0.1.5:51000",
		DstAddr:         "10.0.2.7:443",
		Protocol:        "TCP",
		PolicyID:        7,
		InZone:          1,
		OutZone:         2,
		SessionPkts:     2,
		SessionBytes:    100,
		RevSessionPkts:  700_000,
		RevSessionBytes: 1 << 30,
	}
	got := formatLogMessage(rec)
	want := fmt.Sprintf("pkts=%d bytes=%d", uint64(700_002), uint64(100+(1<<30)))
	if !strings.Contains(got, want) {
		t.Fatalf("formatLogMessage(asymmetric close) = %q, want %q", got, want)
	}

	overflow := rec
	overflow.SessionPkts = math.MaxUint64 - 1
	overflow.RevSessionPkts = 10
	overflow.SessionBytes = math.MaxUint64 - 1
	overflow.RevSessionBytes = 10
	gotOverflow := formatLogMessage(overflow)
	wantOverflow := fmt.Sprintf("pkts=%d bytes=%d", uint64(math.MaxUint64), uint64(math.MaxUint64))
	if !strings.Contains(gotOverflow, wantOverflow) {
		t.Fatalf("formatLogMessage(overflow close) = %q, want %q", gotOverflow, wantOverflow)
	}
}
