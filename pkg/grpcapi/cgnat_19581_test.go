package grpcapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/termsafe"
)

func TestCGNATConsistencyAndTestLoggingGRPC19581(t *testing.T) {
	srv := NewServer("", Config{
		NATConsistencyFn: func() (*dpuserspace.NATConsistencyReportWire, error) {
			return &dpuserspace.NATConsistencyReportWire{
				Consistent:        true,
				PoolsAudited:      2,
				ActiveSessions:    42,
				AllocatedPorts:    42,
				ActivePBABlocks:   3,
				QuarantinedBlocks: 1,
				PCPPins:           2,
			}, nil
		},
		NATTestLoggingFn: func() (string, error) {
			return "Emitted 1 NAT attribution test event(s) (IPFIX datagrams: 1, syslog records: 1)", nil
		},
	})

	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-consistency"})
	if err != nil {
		t.Fatalf("ShowText(nat-consistency) err: %v", err)
	}
	if !strings.Contains(resp.Output, "NAT Consistency Audit: CONSISTENT") ||
		!strings.Contains(resp.Output, "Active PBA blocks:  3") ||
		!strings.Contains(resp.Output, "Quarantined blocks: 1") {
		t.Fatalf("unexpected consistency output:\n%s", resp.Output)
	}

	act, err := srv.SystemAction(context.Background(), &pb.SystemActionRequest{Action: "nat-test-logging"})
	if err != nil {
		t.Fatalf("SystemAction(nat-test-logging) err: %v", err)
	}
	if !strings.Contains(act.Message, "Emitted 1 NAT attribution test event") {
		t.Fatalf("unexpected test-logging message: %q", act.Message)
	}
}

func TestCGNATTermSafeAndErrorPropagation19581(t *testing.T) {
	// Seat 3 #1: helper-sourced violation fields and pool names MUST be sanitized
	// with termsafe.SanitizeForDisplay so ESC / ANSI sequences cannot reach TTYs.
	evil := "\x1b[31mevil\r\ncontrol\x07"
	rep := &dpuserspace.NATConsistencyReportWire{
		Consistent: false,
		Violations: []dpuserspace.NATConsistencyViolationWire{
			{Check: "check" + evil, PoolName: "pool" + evil, Detail: "detail" + evil},
		},
	}
	out := FormatNATConsistencyReport(rep)
	if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') || strings.ContainsRune(out, '\r') {
		t.Fatalf("FormatNATConsistencyReport leaked raw control bytes: %q", out)
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !termsafe.DisplaySafe(line) {
			t.Fatalf("FormatNATConsistencyReport line not DisplaySafe: %q", line)
		}
	}

	// Nil report MUST render unavailable (never CONSISTENT).
	unavail := FormatNATConsistencyReport(nil)
	if !strings.Contains(unavail, "unavailable") || strings.Contains(unavail, "CONSISTENT") {
		t.Fatalf("nil report rendered wrong verdict: %q", unavail)
	}

	// Summary formatter: sorted order, includes NATLogEventsDroppedTotal and
	// PBAQuarantinedBlocks pools, and termsafe-escapes pool names.
	occ := map[string]dpuserspace.SourceNATPoolStatus{
		"z-pool" + evil: {PoolName: "z-pool" + evil, PBAEnabled: true, PBABlockSize: 64, PBAActiveBlocks: 2},
		"a-drop":        {PoolName: "a-drop", NATLogEventsDroppedTotal: 7},
		"b-quar":        {PoolName: "b-quar", PBAQuarantinedBlocks: 3},
		"c-idle":        {PoolName: "c-idle"},
	}
	sum := FormatNATSourceCGNATSummary(occ)
	if strings.ContainsRune(sum, '\x1b') || strings.ContainsRune(sum, '\x07') {
		t.Fatalf("FormatNATSourceCGNATSummary leaked raw control bytes: %q", sum)
	}
	idxA := strings.Index(sum, "a-drop")
	idxB := strings.Index(sum, "b-quar")
	idxZ := strings.Index(sum, "z-pool")
	if idxA < 0 || idxB < 0 || idxZ < 0 || !(idxA < idxB && idxB < idxZ) {
		t.Fatalf("expected sorted pools a-drop < b-quar < z-pool in:\n%s", sum)
	}
	if strings.Contains(sum, "c-idle") {
		t.Fatalf("idle non-PBA pool should be omitted:\n%s", sum)
	}

	// Seat 3 #3: audit failure MUST return a gRPC error (matching local CLI exit).
	errSrv := NewServer("", Config{
		NATConsistencyFn: func() (*dpuserspace.NATConsistencyReportWire, error) {
			return nil, errors.New("helper ipc timeout " + evil)
		},
	})
	_, err := errSrv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "nat-consistency"})
	if err == nil {
		t.Fatal("expected gRPC error from ShowText(nat-consistency) when audit fails")
	}
	if strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("gRPC error leaked raw ESC byte: %q", err.Error())
	}
}
