package grpcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/termsafe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestShowSecurityLogZoneCollision19938(t *testing.T) {
	id123 := config.StableZoneID("lab123")
	id372 := config.StableZoneID("lab372")
	idZero := config.StableZoneID("dept5146")

	dp := &zoneApplyGRPCDP{result: &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{
			"lab123":   id123,
			"lab372":   id372,
			"dept5146": idZero,
		},
	}}
	eb := logging.NewEventBuffer(16)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.1:1000", DstAddr: "10.9.0.1:80", Protocol: "TCP", InZone: uint16(id123), InZoneName: "lab123"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.2.0.2:1000", DstAddr: "10.9.0.2:80", Protocol: "TCP", InZone: uint16(id372), InZoneName: "lab372"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.3:1000", DstAddr: "10.9.0.3:80", Protocol: "TCP", InZone: uint16(id123)}) // unnamed ambiguous historical row
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.4.0.4:1000", DstAddr: "10.9.0.4:80", Protocol: "TCP", InZone: 0, InZoneName: "dept5146"})
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", SrcAddr: "10.5.0.5:1000", DstAddr: "10.9.0.5:80", Protocol: "TCP", InZone: 0, OutZone: 0})

	s := newZoneServer19351(t, &zoneSessionDP19351{Manager: dataplane.New(), result: dp.result}, map[string]*config.ZoneConfig{
		"lab123":   {Name: "lab123"},
		"lab372":   {Name: "lab372"},
		"dept5146": {Name: "dept5146"},
	}, nil, nil)
	s.eventBuf = eb

	resp123, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone lab123"})
	if err != nil {
		t.Fatalf("ShowText(zone lab123): %v", err)
	}
	if !strings.Contains(resp123.Output, "10.1.0.1") || strings.Contains(resp123.Output, "10.2.0.2") || strings.Contains(resp123.Output, "10.3.0.3") {
		t.Fatalf("zone lab123 aliased another zone or unnamed row:\n%s", resp123.Output)
	}

	resp372, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone lab372"})
	if err != nil {
		t.Fatalf("ShowText(zone lab372): %v", err)
	}
	if !strings.Contains(resp372.Output, "10.2.0.2") || strings.Contains(resp372.Output, "10.1.0.1") || strings.Contains(resp372.Output, "10.3.0.3") {
		t.Fatalf("zone lab372 aliased another zone or unnamed row:\n%s", resp372.Output)
	}

	respZero, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone dept5146"})
	if err != nil {
		t.Fatalf("ShowText(zone dept5146): %v", err)
	}
	if !strings.Contains(respZero.Output, "10.4.0.4") || strings.Contains(respZero.Output, "10.5.0.5") {
		t.Fatalf("zone dept5146 matched unassigned zone-0 row:\n%s", respZero.Output)
	}

	respUnk, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone unknown"})
	if err != nil {
		t.Fatalf("ShowText(zone unknown): %v", err)
	}
	if !strings.Contains(respUnk.Output, "10.5.0.5") {
		t.Fatalf("zone unknown missing unassigned row:\n%s", respUnk.Output)
	}
}

func TestShowTextSecurityLogErrorStatus19939(t *testing.T) {
	eb := logging.NewEventBuffer(8)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.1:1", DstAddr: "10.0.0.2:80", Protocol: "TCP", ProtocolNum: 6})
	dp := &zoneApplyGRPCDP{result: &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{"trust": 1},
	}}
	s := &Server{eventBuf: eb, dp: dp}

	// Invalid protocol -> InvalidArgument, not OK.
	if resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "protocol tcpx"}); status.Code(err) != codes.InvalidArgument || resp != nil {
		t.Fatalf("protocol tcpx: resp=%v err=%v (code %v), want nil resp + InvalidArgument", resp, err, status.Code(err))
	}
	// Unknown zone -> InvalidArgument.
	if resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone nosuch"}); status.Code(err) != codes.InvalidArgument || resp != nil {
		t.Fatalf("zone nosuch: resp=%v err=%v (code %v), want nil resp + InvalidArgument", resp, err, status.Code(err))
	}
	// Missing active apply result for named zone -> FailedPrecondition.
	sNoApply := &Server{eventBuf: eb}
	if resp, err := sNoApply.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone trust"}); status.Code(err) != codes.FailedPrecondition || resp != nil {
		t.Fatalf("zone trust without apply: resp=%v err=%v (code %v), want nil resp + FailedPrecondition", resp, err, status.Code(err))
	}
	// Valid zero-row filter -> OK with "no events recorded".
	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "protocol icmp"})
	if err != nil {
		t.Fatalf("valid zero-row filter failed: %v", err)
	}
	if !strings.Contains(resp.Output, "no events recorded") {
		t.Fatalf("valid zero-row output = %q, want 'no events recorded'", resp.Output)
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

	sw := &Server{eventBuf: wrapped}
	sf := &Server{eventBuf: fresh}

	respW, err := sw.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log"})
	if err != nil {
		t.Fatalf("wrapped ShowText: %v", err)
	}
	respF, err := sf.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log"})
	if err != nil {
		t.Fatalf("fresh ShowText: %v", err)
	}
	if strings.Count(respW.Output, "event history truncated") != 1 || !strings.Contains(respW.Output, "oldest retained seq=3") {
		t.Fatalf("wrapped remote output missing single truncation notice:\n%s", respW.Output)
	}
	if strings.Contains(respF.Output, "event history truncated") {
		t.Fatalf("fresh remote output unexpectedly printed truncation notice:\n%s", respF.Output)
	}

	respWZero, err := sw.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "protocol icmp"})
	if err != nil {
		t.Fatalf("wrapped zero-row ShowText: %v", err)
	}
	if !strings.Contains(respWZero.Output, "no events recorded") || strings.Count(respWZero.Output, "event history truncated") != 1 {
		t.Fatalf("wrapped zero-row remote output missing notice:\n%s", respWZero.Output)
	}
}

func TestShowSecurityLogDiagnosticReasons19942(t *testing.T) {
	eb := logging.NewEventBuffer(16)
	eb.Add(logging.EventRecord{
		Time:   time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC),
		Type:   "BOOTSTRAP_IMPORT_FAILED",
		Reason: "bootstrap parse failed at line 4",
	})
	eb.Add(logging.EventRecord{
		Time:   time.Date(2026, 12, 15, 11, 0, 1, 0, time.UTC),
		Type:   "BOOTSTRAP_IMPORT_FAILED",
		Reason: "bootstrap secret-check failed\x1b[31m\nspoofed-row",
	})
	eb.Add(logging.EventRecord{
		Time:         time.Date(2026, 12, 15, 11, 0, 2, 0, time.UTC),
		Type:         "POLICY_DENY",
		Action:       "deny",
		Reason:       "D11 inner-src-mismatch",
		IngressIface: "st0.0",
	})
	eb.Add(logging.EventRecord{
		Time:         time.Date(2026, 12, 15, 11, 0, 3, 0, time.UTC),
		Type:         "POLICY_DENY",
		Action:       "deny",
		Reason:       "D11 policy-missing\x1b[2J",
		IngressIface: "st0.1",
	})
	eb.Add(logging.EventRecord{
		Time:        time.Date(2026, 12, 15, 11, 0, 4, 0, time.UTC),
		Type:        "SESSION_CLOSE",
		SrcAddr:     "10.0.1.1:1000",
		DstAddr:     "10.0.2.2:443",
		Protocol:    "TCP",
		CloseReason: "TCP FIN",
		Reason:      "general-reason-must-not-override-close",
	})

	s := &Server{eventBuf: eb}
	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log"})
	if err != nil {
		t.Fatalf("ShowText: %v", err)
	}
	out := resp.Output
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("embedded newline forged extra output lines (got %d, want 6):\n%q", len(lines), out)
	}
	for _, line := range lines {
		if !termsafe.DisplaySafe(line) {
			t.Fatalf("remote security-log line not display-safe:\n%q", line)
		}
	}

	for _, want := range []string{
		`reason="bootstrap parse failed at line 4"`,
		`bootstrap secret-check failed`,
		`iface=st0.0`,
		`reason="D11 inner-src-mismatch"`,
		`iface=st0.1`,
		`D11 policy-missing`,
		`reason="TCP FIN"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("remote security-log output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "general-reason-must-not-override-close") {
		t.Errorf("SESSION_CLOSE leaked general Reason instead of CloseReason:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "BOOTSTRAP_IMPORT_FAILED") {
			if strings.Contains(line, "->") || strings.Contains(line, "policy=") || strings.Contains(line, "zone=") {
				t.Errorf("BOOTSTRAP_IMPORT_FAILED fabricated flow fields: %q", line)
			}
		}
	}
}
