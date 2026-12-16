package ipmon

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestFormatStatusRendersAppliedOnlyRoutesDuringWithdrawal20207 verifies that
// routes still present in AppliedRoutes after leaving desired Routes (for
// example during a pending or failing withdrawal after recovery to PASS, or
// across a next-hop change) are rendered explicitly rather than hidden behind
// "(none applied)".
func TestFormatStatusRendersAppliedOnlyRoutesDuringWithdrawal20207(t *testing.T) {
	t.Run("pass policy with single applied-only route", func(t *testing.T) {
		var buf bytes.Buffer
		FormatStatus(&buf, []PolicyStatus{
			{
				Name:         "wan-failover",
				Probe:        "WAN",
				Known:        true,
				PassingTests: []string{"wan-a"},
				AppliedRoutes: []config.RouteOverlayEntry{
					{RoutingInstance: "", Destination: "0.0.0.0/0", NextHop: "198.51.100.2"},
				},
			},
		})
		out := buf.String()
		if strings.Contains(out, "(none applied)") {
			t.Fatalf("must not print (none applied) while an applied route remains:\n%s", out)
		}
		if !strings.Contains(out, "Route-Action:\n") {
			t.Fatalf("expected singular Route-Action header for 1 stale applied row:\n%s", out)
		}
		if !strings.Contains(out, "inet.0") || !strings.Contains(out, "0.0.0.0/0") ||
			!strings.Contains(out, "198.51.100.2") || !strings.Contains(out, "WITHDRAWING (still applied)") {
			t.Fatalf("expected stale applied route row with WITHDRAWING state:\n%s", out)
		}
	})

	t.Run("desired next-hop replaced while old next-hop still applied", func(t *testing.T) {
		var buf bytes.Buffer
		FormatStatus(&buf, []PolicyStatus{
			{
				Name:         "wan-failover",
				Probe:        "WAN",
				Failed:       true,
				Known:        true,
				FailingTests: []string{"wan-a"},
				Routes: []config.RouteOverlayEntry{
					{RoutingInstance: "ISP-B", Destination: "0.0.0.0/0", NextHop: "198.51.100.3"},
				},
				AppliedRoutes: []config.RouteOverlayEntry{
					{RoutingInstance: "ISP-B", Destination: "0.0.0.0/0", NextHop: "198.51.100.2"},
				},
			},
		})
		out := buf.String()
		if strings.Contains(out, "(none applied)") {
			t.Fatalf("unexpected (none applied):\n%s", out)
		}
		if !strings.Contains(out, "Route-Actions:\n") {
			t.Fatalf("expected plural Route-Actions header for 2 rows:\n%s", out)
		}
		if !strings.Contains(out, "198.51.100.3") || !strings.Contains(out, "PENDING") {
			t.Fatalf("expected new desired next-hop as PENDING:\n%s", out)
		}
		if !strings.Contains(out, "198.51.100.2") || !strings.Contains(out, "WITHDRAWING (still applied)") {
			t.Fatalf("expected old applied next-hop as WITHDRAWING:\n%s", out)
		}
	})
}

// TestEngineStatusShowsWithdrawingRoutesUntilWithdrawalConverges20207 drives
// the Engine from a converged FAIL overlay back to PASS while actuation is
// blocked, verifying that Status/FormatStatus agree with RoutesApplied until
// withdrawal actually converges.
func TestEngineStatusShowsWithdrawingRoutesUntilWithdrawalConverges20207(t *testing.T) {
	var succeed atomic.Bool
	succeed.Store(true)
	e := New(func(context.Context) bool { return succeed.Load() })
	e.debounce = 5 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(testPolicyConfig(), passResults())
	e.Start()
	defer e.Stop()

	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	deadline := time.Now().Add(500 * time.Millisecond)
	for e.RoutesApplied() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := e.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied = %d after fail convergence, want 2", got)
	}

	// Block actuation before recovery so the desired overlay empties while
	// appliedOverlay retains the two live routes.
	succeed.Store(false)
	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	time.Sleep(60 * time.Millisecond)

	if got := e.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied = %d while withdrawal blocked, want 2", got)
	}
	var buf bytes.Buffer
	FormatStatus(&buf, e.Status())
	out := buf.String()
	if !strings.Contains(out, "Status: PASS") {
		t.Fatalf("expected PASS status after probe recovery:\n%s", out)
	}
	if strings.Contains(out, "(none applied)") {
		t.Fatalf("FormatStatus must not print (none applied) while RoutesApplied=%d:\n%s", e.RoutesApplied(), out)
	}
	if got := strings.Count(out, "WITHDRAWING (still applied)"); got != 2 {
		t.Fatalf("expected 2 WITHDRAWING rows while withdrawal blocked, got %d:\n%s", got, out)
	}

	// Unblock actuation and verify withdrawal converges cleanly.
	succeed.Store(true)
	deadline = time.Now().Add(500 * time.Millisecond)
	for e.RoutesApplied() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := e.RoutesApplied(); got != 0 {
		t.Fatalf("RoutesApplied = %d after withdrawal convergence, want 0", got)
	}
	buf.Reset()
	FormatStatus(&buf, e.Status())
	out = buf.String()
	if !strings.Contains(out, "(none applied)") {
		t.Fatalf("expected (none applied) once withdrawal converged:\n%s", out)
	}
	if strings.Contains(out, "WITHDRAWING") {
		t.Fatalf("unexpected WITHDRAWING row after withdrawal converged:\n%s", out)
	}
}
