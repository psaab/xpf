package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/termsafe"
)

func TestShowSecurityLogZoneCollision19938(t *testing.T) {
	id123 := config.StableZoneID("lab123")
	id372 := config.StableZoneID("lab372")
	idZero := config.StableZoneID("dept5146")

	store := newPolicyHitCountCLIStore(t, true)
	cfg := store.ActiveConfig()
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"lab123":   {Name: "lab123"},
		"lab372":   {Name: "lab372"},
		"dept5146": {Name: "dept5146"},
	}
	res := &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{
			"lab123":   id123,
			"lab372":   id372,
			"dept5146": idZero,
		},
	}

	eb := logging.NewEventBuffer(16)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.1:1000", DstAddr: "10.9.0.1:80", Protocol: "TCP", InZone: uint16(id123), InZoneName: "lab123"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.2.0.2:1000", DstAddr: "10.9.0.2:80", Protocol: "TCP", InZone: uint16(id372), InZoneName: "lab372"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.3:1000", DstAddr: "10.9.0.3:80", Protocol: "TCP", InZone: uint16(id123)}) // unnamed ambiguous historical row
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.4.0.4:1000", DstAddr: "10.9.0.4:80", Protocol: "TCP", InZone: 0, InZoneName: "dept5146"})
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", SrcAddr: "10.5.0.5:1000", DstAddr: "10.9.0.5:80", Protocol: "TCP", InZone: 0, OutZone: 0})

	c := &CLI{store: store, eventBuf: eb, dp: &quarantineSessionCLIDP10530{result: res}}

	out123 := captureStdout(t, func() {
		if err := c.showSecurityLog([]string{"zone", "lab123"}); err != nil {
			t.Fatalf("showSecurityLog(zone lab123): %v", err)
		}
	})
	if !strings.Contains(out123, "10.1.0.1") {
		t.Fatalf("lab123 output missing lab123 row:\n%s", out123)
	}
	if strings.Contains(out123, "10.2.0.2") || strings.Contains(out123, "10.3.0.3") {
		t.Fatalf("lab123 output aliased lab372 or unnamed colliding row:\n%s", out123)
	}

	out372 := captureStdout(t, func() {
		if err := c.showSecurityLog([]string{"zone", "lab372"}); err != nil {
			t.Fatalf("showSecurityLog(zone lab372): %v", err)
		}
	})
	if !strings.Contains(out372, "10.2.0.2") || strings.Contains(out372, "10.1.0.1") || strings.Contains(out372, "10.3.0.3") {
		t.Fatalf("lab372 output wrong:\n%s", out372)
	}

	outZero := captureStdout(t, func() {
		if err := c.showSecurityLog([]string{"zone", "dept5146"}); err != nil {
			t.Fatalf("showSecurityLog(zone dept5146): %v", err)
		}
	})
	if !strings.Contains(outZero, "10.4.0.4") || strings.Contains(outZero, "10.5.0.5") {
		t.Fatalf("dept5146 output wrong:\n%s", outZero)
	}

	outUnk := captureStdout(t, func() {
		if err := c.showSecurityLog([]string{"zone", "unknown"}); err != nil {
			t.Fatalf("showSecurityLog(zone unknown): %v", err)
		}
	})
	if !strings.Contains(outUnk, "10.5.0.5") {
		t.Fatalf("zone unknown missing unassigned row:\n%s", outUnk)
	}
}

func TestShowSecurityLogHistoryTruncatedNotice19940(t *testing.T) {
	wrapped := logging.NewEventBuffer(3)
	for i := 1; i <= 5; i++ {
		proto := "TCP"
		if i <= 2 {
			proto = "ICMP"
		}
		wrapped.Add(logging.EventRecord{Time: time.Unix(int64(i), 0), Type: "SESSION_OPEN", Protocol: proto, SrcAddr: "10.0.0.1:1"})
	}
	fresh := logging.NewEventBuffer(3)
	for i := 3; i <= 5; i++ {
		fresh.Add(logging.EventRecord{Time: time.Unix(int64(i), 0), Type: "SESSION_OPEN", Protocol: "TCP", SrcAddr: "10.0.0.1:1"})
	}

	cw := &CLI{eventBuf: wrapped}
	cf := &CLI{eventBuf: fresh}

	outW := captureStdout(t, func() {
		if err := cw.showSecurityLog(nil); err != nil {
			t.Fatalf("wrapped showSecurityLog: %v", err)
		}
	})
	outF := captureStdout(t, func() {
		if err := cf.showSecurityLog(nil); err != nil {
			t.Fatalf("fresh showSecurityLog: %v", err)
		}
	})
	if strings.Count(outW, "event history truncated") != 1 || !strings.Contains(outW, "oldest retained seq=3") {
		t.Fatalf("wrapped local CLI output missing single truncation notice:\n%s", outW)
	}
	if strings.Contains(outF, "event history truncated") {
		t.Fatalf("fresh local CLI output unexpectedly reported truncation:\n%s", outF)
	}

	// Filtered zero-row query on wrapped ring still prints bounded-history notice.
	outWZero := captureStdout(t, func() {
		if err := cw.showSecurityLog([]string{"protocol", "icmp"}); err != nil {
			t.Fatalf("wrapped filtered showSecurityLog: %v", err)
		}
	})
	if !strings.Contains(outWZero, "no events recorded") || strings.Count(outWZero, "event history truncated") != 1 {
		t.Fatalf("wrapped zero-row local CLI output missing notice:\n%s", outWZero)
	}
}

func TestShowSecurityLogBootstrapAndFallbackReason19942(t *testing.T) {
	eb := logging.NewEventBuffer(8)
	eb.Add(logging.EventRecord{
		Time:   time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		Type:   "BOOTSTRAP_IMPORT_FAILED",
		Reason: "day-0 syntax error\x1b[31m\nforged",
	})
	eb.Add(logging.EventRecord{
		Time:    time.Date(2026, 12, 15, 10, 0, 1, 0, time.UTC),
		Type:    "CUSTOM_DIAG",
		SrcAddr: "10.0.0.1:1", DstAddr: "10.0.0.2:2", Protocol: "TCP",
		Reason: "diag-context-19942",
	})
	c := &CLI{eventBuf: eb}
	out := captureStdout(t, func() {
		if err := c.showSecurityLog(nil); err != nil {
			t.Fatalf("showSecurityLog: %v", err)
		}
	})
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("embedded newline forged extra output lines (got %d, want 3):\n%q", len(lines), out)
	}
	for _, line := range lines {
		if !termsafe.DisplaySafe(line) {
			t.Fatalf("line contains raw terminal control bytes:\n%q", line)
		}
		if strings.Contains(line, "BOOTSTRAP_IMPORT_FAILED") && strings.Contains(line, "source-address=") {
			t.Fatalf("bootstrap event fabricated flow fields:\n%s", line)
		}
	}
	if !strings.Contains(out, "BOOTSTRAP_IMPORT_FAILED") || !strings.Contains(out, "day-0 syntax error") {
		t.Fatalf("missing bootstrap diagnostic reason:\n%s", out)
	}
	if !strings.Contains(out, `reason="diag-context-19942"`) {
		t.Fatalf("fallback default event omitted Reason:\n%s", out)
	}
}
