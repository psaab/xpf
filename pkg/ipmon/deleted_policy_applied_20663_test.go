package ipmon

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeletedPolicyRetainsWithdrawingAppliedRoutesUntilConverged20663(t *testing.T) {
	var succeed atomic.Bool
	succeed.Store(true)
	e := New(func(context.Context) bool { return succeed.Load() })
	e.debounce = 5 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(testPolicyConfig(), passResults())
	e.Start()
	defer e.Stop()

	// 1. Converge two applied failover routes under policy wan-failover.
	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	deadline := time.Now().Add(500 * time.Millisecond)
	for e.RoutesApplied() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := e.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied after fail convergence = %d, want 2", got)
	}

	// 2. Pause/fail withdrawal actuation and delete the monitoring policy.
	succeed.Store(false)
	e.Apply(nil, passResults())

	if got := e.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied while withdrawal failing = %d, want 2", got)
	}
	statuses := e.Status()
	if len(statuses) != 1 {
		t.Fatalf("len(Status()) = %d, want 1 withdrawal-only row; got %+v", len(statuses), statuses)
	}
	ps := statuses[0]
	if !ps.Removed || ps.Failed || ps.Known || len(ps.Routes) != 0 || len(ps.AppliedRoutes) != 2 {
		t.Fatalf("withdrawal-only PolicyStatus = %+v, want Removed=true Failed=false Known=false Routes=0 AppliedRoutes=2", ps)
	}

	var buf bytes.Buffer
	FormatStatus(&buf, statuses)
	out := buf.String()
	if strings.Contains(out, "No IP monitoring policies configured") {
		t.Fatalf("FormatStatus hid withdrawing applied routes behind empty banner:\n%s", out)
	}
	if strings.Contains(out, "RPM Probes:") || strings.Contains(out, "Status: FAIL") || strings.Contains(out, "Status: PASS") {
		t.Fatalf("FormatStatus synthesized probe health for removed policy:\n%s", out)
	}
	if strings.Count(out, "WITHDRAWING (still applied)") != 2 {
		t.Fatalf("expected 2 WITHDRAWING (still applied) rows, got:\n%s", out)
	}

	// 3. Release successful withdrawal actuation -> both Status and RoutesApplied clear.
	succeed.Store(true)
	deadline = time.Now().Add(500 * time.Millisecond)
	for e.RoutesApplied() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := e.RoutesApplied(); got != 0 {
		t.Fatalf("RoutesApplied after successful withdrawal = %d, want 0", got)
	}
	if got := e.Status(); len(got) != 0 {
		t.Fatalf("Status() after converged withdrawal = %+v, want empty", got)
	}
	buf.Reset()
	FormatStatus(&buf, e.Status())
	if !strings.Contains(buf.String(), "No IP monitoring policies configured") {
		t.Fatalf("FormatStatus after converged withdrawal = %q, want empty banner", buf.String())
	}
}
