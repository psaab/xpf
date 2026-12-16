package grpcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestFabricMonitorInterfaceRolloutGraceEndToEnd20551 exercises the real
// fabricAuthStreamInterceptor -> Server.MonitorInterface chain (not a stub
// handler) to verify #20551:
//   - keyed, unarmed, tokenless MonitorInterface succeeds during rollout grace;
//   - keyed, unarmed, present-but-invalid args token still fails Unauthenticated
//     with the argument-mismatch reason;
//   - keyed, armed, tokenless MonitorInterface is rejected Unauthenticated;
//   - keyed, method-only connection token with missing args token fails with
//     the accurate missing-token reason.
func TestFabricMonitorInterfaceRolloutGraceEndToEnd20551(t *testing.T) {
	req := &pb.MonitorInterfaceRequest{InterfaceName: "lo"}

	runThroughRealHandler := func(t *testing.T, s *Server, md metadata.MD) error {
		t.Helper()
		ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(), md))
		defer cancel()
		st := &capMonitorStream9891{ctx: ctx, cancel: cancel}
		errc := make(chan error, 1)
		go func() {
			errc <- s.fabricAuthStreamInterceptor(nil, st,
				&grpc.StreamServerInfo{FullMethod: pb.BpfrxService_MonitorInterface_FullMethodName},
				func(srv interface{}, ss grpc.ServerStream) error {
					return s.MonitorInterface(req, monitorInterfaceStreamAdapter13050{ss})
				})
		}()
		select {
		case err := <-errc:
			return err
		case <-time.After(150 * time.Millisecond):
			cancel()
			err := <-errc
			if err == nil || status.Code(err) == codes.Canceled || err == context.Canceled {
				return nil
			}
			return err
		}
	}

	t.Run("unarmed_tokenless_grace_admits_real_handler", func(t *testing.T) {
		s := monitorBudgetStore9891(t)
		s.fabricAuthKeyFn = func() []byte { return streamArgsTestKey11082 }
		if err := runThroughRealHandler(t, s, metadata.MD{}); err != nil {
			t.Fatalf("unarmed tokenless MonitorInterface during rollout grace failed: %v", err)
		}
	})

	t.Run("unarmed_with_bogus_args_token_rejected_as_mismatch", func(t *testing.T) {
		s := monitorBudgetStore9891(t)
		s.fabricAuthKeyFn = func() []byte { return streamArgsTestKey11082 }
		md := metadata.Pairs(fabricAuthArgsBoundKey, "deadbeef")
		err := runThroughRealHandler(t, s, md)
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("bogus args token under grace: got %v, want Unauthenticated", err)
		}
		if !strings.Contains(err.Error(), "stream arguments do not match the token") {
			t.Errorf("bogus args token error = %q, want mismatch cause", err.Error())
		}
	})

	t.Run("armed_tokenless_rejected", func(t *testing.T) {
		s := monitorBudgetStore9891(t)
		s.fabricAuthKeyFn = func() []byte { return streamArgsTestKey11082 }
		s.fabricPeerAuthSeen.Store(true)
		err := runThroughRealHandler(t, s, metadata.MD{})
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("armed tokenless MonitorInterface: got %v, want Unauthenticated", err)
		}
	})

	t.Run("legacy_method_token_without_args_token_reports_missing_cause", func(t *testing.T) {
		s := monitorBudgetStore9891(t)
		s.fabricAuthKeyFn = func() []byte { return streamArgsTestKey11082 }
		md := metadata.Pairs(fabricAuthMetadataKey,
			fabricAuthTokenHex(streamArgsTestKey11082, time.Now(), pb.BpfrxService_MonitorInterface_FullMethodName))
		err := runThroughRealHandler(t, s, md)
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("legacy method-only token without args token: got %v, want Unauthenticated", err)
		}
		if !strings.Contains(err.Error(), "missing stream args-bound token") {
			t.Errorf("missing args token error = %q, want accurate missing-token cause", err.Error())
		}
	})
}
