package grpcapi

import (
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestGetEventsChargesShowSecurityLogUnfiltered_20187 verifies that
// deny-commands "^show security log$" covers both unfiltered and filtered
// gRPC GetEvents requests while leaving daemon-log ShowText ("log:messages")
// governed exclusively by "show log" (#20187).
func TestGetEventsChargesShowSecurityLogUnfiltered_20187(t *testing.T) {
	denySecLog := cfg16067(t, `^show security log$`, "")
	if err := gateDecide7172(t, denySecLog, "GetEvents", &pb.GetEventsRequest{}); err == nil {
		t.Fatal("unfiltered GetEvents{} ALLOWED under deny-commands ^show security log$ (#20187)")
	}
	if err := gateDecide7172(t, denySecLog, "GetEvents", &pb.GetEventsRequest{Protocol: "tcp"}); err == nil {
		t.Fatal("filtered GetEvents{Protocol:tcp} ALLOWED under deny-commands ^show security log$ (#20187)")
	}
	if err := gateDecide7172(t, denySecLog, "ShowText", &pb.ShowTextRequest{Topic: "log:messages"}); err != nil {
		t.Fatalf("daemon-log ShowText(log:messages) unexpectedly refused under ^show security log$: %v", err)
	}

	// Control: daemon-log deny (`^show log$`) must refuse ShowText(log:messages)
	// without coupling to GetEvents.
	denyDaemonLog := cfg16067(t, `^show log$`, "")
	if err := gateDecide7172(t, denyDaemonLog, "GetEvents", &pb.GetEventsRequest{}); err != nil {
		t.Fatalf("unfiltered GetEvents{} unexpectedly refused under daemon-log-only ^show log$: %v", err)
	}
	if err := gateDecide7172(t, denyDaemonLog, "ShowText", &pb.ShowTextRequest{Topic: "log:messages"}); err == nil {
		t.Fatal("daemon-log ShowText(log:messages) ALLOWED under ^show log$")
	}
}
