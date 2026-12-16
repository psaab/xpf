package logging

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

// TestStandardSessionCloseReportsBidirectionalTotals20474 pins #20474:
// unqualified pkts=/bytes= on standard SESSION_CLOSE lines (default syslog,
// default local-log writer, and tracewriter text lines) must sum forward and
// reverse counters with saturating arithmetic rather than emitting only
// client->server counts, while structured RT_FLOW_SESSION_CLOSE keeps separate
// client/server fields unchanged.
func TestStandardSessionCloseReportsBidirectionalTotals20474(t *testing.T) {
	const (
		fwdPkts  uint64 = 2
		fwdBytes uint64 = 100
		revPkts  uint64 = 700_000
		revBytes uint64 = 1 << 30 // 1 GiB download
	)
	rec := EventRecord{
		Time:            time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Type:            "SESSION_CLOSE",
		SrcAddr:         "10.0.1.5:51000",
		DstAddr:         "10.0.2.7:443",
		Protocol:        "TCP",
		PolicyID:        7,
		InZone:          1,
		OutZone:         2,
		InZoneName:      "trust",
		OutZoneName:     "untrust",
		SessionPkts:     fwdPkts,
		SessionBytes:    fwdBytes,
		RevSessionPkts:  revPkts,
		RevSessionBytes: revBytes,
		CloseReason:     "TCP FIN",
		PolicyName:      "allow-web",
		AppName:         "junos-https",
	}

	wantPkts := fmt.Sprintf("pkts=%d", fwdPkts+revPkts)
	wantBytes := fmt.Sprintf("bytes=%d", fwdBytes+revBytes)

	std := formatSyslogMsg(rec)
	if !strings.Contains(std, wantPkts) || !strings.Contains(std, wantBytes) {
		t.Fatalf("standard SESSION_CLOSE line = %q, want %q and %q", std, wantPkts, wantBytes)
	}

	tw := &TraceWriter{}
	tr := tw.formatTrace(rec)
	if !strings.Contains(tr, wantPkts) || !strings.Contains(tr, wantBytes) {
		t.Fatalf("trace SESSION_CLOSE line = %q, want %q and %q", tr, wantPkts, wantBytes)
	}

	structured := formatStructuredMsg(rec, 6)
	for _, want := range []string{
		`packets-from-client="2" bytes-from-client="100"`,
		fmt.Sprintf(`packets-from-server="%d" bytes-from-server="%d"`, revPkts, revBytes),
	} {
		if !strings.Contains(structured, want) {
			t.Fatalf("structured SESSION_CLOSE changed unexpectedly: missing %q in %q", want, structured)
		}
	}
}

// TestStandardSessionCloseCountersSaturateOnOverflow20474 verifies that
// bidirectional summation saturates at math.MaxUint64 instead of wrapping.
func TestStandardSessionCloseCountersSaturateOnOverflow20474(t *testing.T) {
	rec := EventRecord{
		Type:            "SESSION_CLOSE",
		SrcAddr:         "10.0.1.5:51000",
		DstAddr:         "10.0.2.7:443",
		Protocol:        "TCP",
		PolicyID:        7,
		InZoneName:      "trust",
		OutZoneName:     "untrust",
		SessionPkts:     math.MaxUint64 - 5,
		RevSessionPkts:  100,
		SessionBytes:    math.MaxUint64 - 10,
		RevSessionBytes: 500,
	}

	gotPkts, gotBytes := rec.TotalSessionCounters()
	if gotPkts != math.MaxUint64 || gotBytes != math.MaxUint64 {
		t.Fatalf("TotalSessionCounters() = (%d, %d), want (%d, %d)",
			gotPkts, gotBytes, uint64(math.MaxUint64), uint64(math.MaxUint64))
	}

	std := formatSyslogMsg(rec)
	want := fmt.Sprintf("pkts=%d bytes=%d", uint64(math.MaxUint64), uint64(math.MaxUint64))
	if !strings.Contains(std, want) {
		t.Fatalf("standard SESSION_CLOSE overflow line = %q, want %q", std, want)
	}
}
