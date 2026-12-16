package main

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

// configModePromptProbeClient records whether the pre-prompt
// GetConfigModeStatus poll passed a context carrying a deadline. It embeds the
// generated client so only GetConfigModeStatus is stubbed; any other RPC
// nil-panics.
type configModePromptProbeClient struct {
	pb.BpfrxServiceClient
	sawDeadline  bool
	inConfigMode bool
	confirm      bool
}

func (f *configModePromptProbeClient) GetConfigModeStatus(
	ctx context.Context, _ *pb.GetConfigModeStatusRequest, _ ...grpc.CallOption,
) (*pb.GetConfigModeStatusResponse, error) {
	_, f.sawDeadline = ctx.Deadline()
	return &pb.GetConfigModeStatusResponse{
		InConfigMode:   f.inConfigMode,
		ConfirmPending: f.confirm,
	}, nil
}

// TestCheckConfigModePromptUsesBoundedContext_5649 verifies #5649 and #20370:
// the production pre-prompt GetConfigModeStatus poll (ctl.checkConfigModePrompt)
// must use a BOUNDED context (confirmPendingTimeout) so an unresponsive daemon
// cannot wedge the interactive client before Readline.
//
// FAIL-ON-REVERT: replacing queryConfigModeStatus inside checkConfigModePrompt
// with an unbounded context.Background() RPC leaves sawDeadline false and reds
// this test.
func TestCheckConfigModePromptUsesBoundedContext_5649(t *testing.T) {
	fake := &configModePromptProbeClient{inConfigMode: true, confirm: true}
	c := &ctl{client: fake}
	c.configMode.Store(true)

	if !c.checkConfigModePrompt() {
		t.Fatal("checkConfigModePrompt should report the pending state when InConfigMode and ConfirmPending are true")
	}
	if !fake.sawDeadline {
		t.Fatal("GetConfigModeStatus poll must use a bounded context (a deadline); " +
			"context.Background() would let an unresponsive daemon wedge the prompt")
	}
	if !c.configMode.Load() {
		t.Fatal("checkConfigModePrompt unexpectedly exited config mode when InConfigMode was true")
	}

	// A daemon reporting no pending confirm yields false while staying in config mode.
	fake.sawDeadline = false
	fake.confirm = false
	if c.checkConfigModePrompt() {
		t.Fatal("checkConfigModePrompt should be false when ConfirmPending is false")
	}
	if !fake.sawDeadline {
		t.Fatal("second GetConfigModeStatus poll must also carry a deadline")
	}
	if !c.configMode.Load() {
		t.Fatal("checkConfigModePrompt unexpectedly exited config mode when ConfirmPending was false")
	}

	// Session loss (InConfigMode=false) clears config mode and returns false.
	fake.sawDeadline = false
	fake.inConfigMode = false
	fake.confirm = true
	if c.checkConfigModePrompt() {
		t.Fatal("checkConfigModePrompt should return false when InConfigMode is false")
	}
	if !fake.sawDeadline {
		t.Fatal("session-loss GetConfigModeStatus poll must also carry a deadline")
	}
	if c.configMode.Load() {
		t.Fatal("checkConfigModePrompt should have cleared configMode on InConfigMode=false")
	}
}
