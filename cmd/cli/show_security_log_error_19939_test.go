package main

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type directSecurityLogClient19939 struct {
	pb.BpfrxServiceClient
	srv *grpcapi.Server
}

func (d *directSecurityLogClient19939) ShowText(ctx context.Context, in *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	return d.srv.ShowText(ctx, in)
}

// TestRemoteShowSecurityLogOneShotErrorStatus19939 verifies that one-shot CLI
// dispatch (`ctl.dispatch`, which drives main's exit status) returns a non-nil
// error for invalid `show security log` filter arguments while succeeding for
// a valid zero-row filter.
func TestRemoteShowSecurityLogOneShotErrorStatus19939(t *testing.T) {
	eb := logging.NewEventBuffer(8)
	eb.Add(logging.EventRecord{
		Type:        "SESSION_OPEN",
		SrcAddr:     "10.0.1.1:1000",
		DstAddr:     "10.0.2.2:443",
		Protocol:    "TCP",
		ProtocolNum: 6,
	})
	srv := grpcapi.NewServer("", grpcapi.Config{EventBuf: eb})
	c := &ctl{client: &directSecurityLogClient19939{srv: srv}}

	// Invalid protocol must fail with non-nil dispatch error (nonzero exit in main).
	var badErr error
	badOut := captureStdout(t, func() {
		badErr = c.dispatch("show security log protocol tcpx")
	})
	if badErr == nil {
		t.Fatalf("dispatch(invalid protocol) = nil error, want non-nil; stdout=%q", badOut)
	}
	if !strings.Contains(badErr.Error(), "unknown protocol") {
		t.Fatalf("dispatch(invalid protocol) err = %v, want 'unknown protocol'", badErr)
	}
	if badOut != "" {
		t.Fatalf("dispatch(invalid protocol) printed unexpected stdout=%q", badOut)
	}

	// Verify underlying gRPC status directly for invalid protocol vs missing zone state.
	if _, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "protocol tcpx"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ShowText(protocol tcpx) code = %v, want InvalidArgument", status.Code(err))
	}
	if _, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "security-log", Filter: "zone trust"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ShowText(zone trust without apply) code = %v, want FailedPrecondition", status.Code(err))
	}

	// Valid zero-row filter must succeed (nil error -> exit 0).
	var okErr error
	okOut := captureStdout(t, func() {
		okErr = c.dispatch("show security log protocol icmp")
	})
	if okErr != nil {
		t.Fatalf("dispatch(valid zero-row filter) = %v, want nil", okErr)
	}
	if !strings.Contains(okOut, "no events recorded") {
		t.Fatalf("dispatch(valid zero-row filter) stdout = %q, want 'no events recorded'", okOut)
	}
}
