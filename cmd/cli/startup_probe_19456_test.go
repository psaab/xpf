package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type startupProbeServer19456 struct {
	pb.UnimplementedBpfrxServiceServer
	mu         sync.Mutex
	statusResp *pb.GetStatusResponse
	statusErr  error
	showCalls  int
}

func (s *startupProbeServer19456) GetStatus(context.Context, *pb.GetStatusRequest) (*pb.GetStatusResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.statusErr != nil {
		return nil, s.statusErr
	}
	if s.statusResp != nil {
		return s.statusResp, nil
	}
	return &pb.GetStatusResponse{}, nil
}

func (s *startupProbeServer19456) ShowText(_ context.Context, req *pb.ShowTextRequest) (*pb.ShowTextResponse, error) {
	s.mu.Lock()
	s.showCalls++
	s.mu.Unlock()
	return &pb.ShowTextResponse{Output: "topic=" + req.Topic + "\n"}, nil
}

func dialStartupProbeServer19456(t *testing.T, srvImpl *startupProbeServer19456) pb.BpfrxServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	pb.RegisterBpfrxServiceServer(srv, srvImpl)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	dialer := grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	})
	conn, err := grpc.NewClient("passthrough:///bufnet", dialOpts(dialer)...)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return pb.NewBpfrxServiceClient(conn)
}

// #19456: even against an older/unupgraded xpfd whose GetStatus returns
// codes.ResourceExhausted when SessionWalkLimiter is full, the CLI startup
// probe must treat admission ResourceExhausted as proving xpfd IS reachable
// (matching #8597's peer-probe invariant) and allow CLI startup and `-c`
// dispatch to proceed cleanly rather than exiting 1 with "cannot reach xpfd".
func TestStartupProbeTreatsAdmissionResourceExhaustedAsReachable_19456(t *testing.T) {
	fake := &startupProbeServer19456{
		statusErr: status.Error(codes.ResourceExhausted,
			"session scan concurrency limit reached; retry shortly"),
	}
	client := dialStartupProbeServer19456(t, fake)

	resp, err := probeStartup(client, "127.0.0.1:50051")
	if err != nil {
		t.Fatalf("probeStartup with admission ResourceExhausted failed: %v (must proceed as reachable, not 'cannot reach xpfd')", err)
	}
	if resp == nil {
		t.Fatal("probeStartup returned nil response on admission ResourceExhausted")
	}
	if resp.ClusterRole != "" || resp.ClusterNodeId != 0 || resp.Uptime != "" {
		t.Fatalf("degraded startup response = %+v, want empty fields", resp)
	}

	c := &ctl{
		client:        client,
		hostname:      "fw0",
		username:      "ops",
		clusterRole:   resp.ClusterRole,
		clusterNodeID: resp.ClusterNodeId,
	}
	if got := c.operationalPrompt(); got != "ops@fw0> " {
		t.Fatalf("operationalPrompt() = %q, want %q", got, "ops@fw0> ")
	}
	c.startCmd()
	err = c.dispatch("show version")
	c.endCmd()
	if err != nil {
		t.Fatalf("dispatch after ResourceExhausted startup probe: %v", err)
	}
	fake.mu.Lock()
	calls := fake.showCalls
	fake.mu.Unlock()
	if calls != 1 {
		t.Fatalf("ShowText calls = %d, want 1", calls)
	}

	// Once GetStatus recovers, refreshPrompt populates cluster role/node ID.
	fake.mu.Lock()
	fake.statusErr = nil
	fake.statusResp = &pb.GetStatusResponse{
		Uptime:        "4m10s",
		ClusterRole:   "primary",
		ClusterNodeId: 0,
	}
	fake.mu.Unlock()

	c.refreshPrompt()
	if c.clusterRole != "primary" || c.clusterNodeID != 0 {
		t.Fatalf("after refreshPrompt: role=%q node=%d, want primary/0", c.clusterRole, c.clusterNodeID)
	}
	wantPrompt := "{primary:node0}ops@" + c.hostname + "> "
	if got := c.operationalPrompt(); got != wantPrompt {
		t.Fatalf("operationalPrompt() after refresh = %q, want %q", got, wantPrompt)
	}
}

// Control cases for formatConnectBanner: non-empty uptime keeps the uptime
// suffix; degraded empty uptime omits "(uptime: ...)" cleanly.
func TestFormatConnectBanner_19456(t *testing.T) {
	if got, want := formatConnectBanner("12m3s"), "cli — connected to xpfd (uptime: 12m3s)"; got != want {
		t.Fatalf("formatConnectBanner(12m3s) = %q, want %q", got, want)
	}
	gotEmpty := formatConnectBanner("")
	if want := "cli — connected to xpfd"; gotEmpty != want {
		t.Fatalf("formatConnectBanner(\"\") = %q, want %q", gotEmpty, want)
	}
	if strings.Contains(gotEmpty, "(uptime:") {
		t.Fatalf("formatConnectBanner(\"\") must not contain \"(uptime:\": %q", gotEmpty)
	}
}

// Reachable admission ResourceExhausted messages (both the default limiter
// text and legacy/custom admission descriptions) must allow CLI startup.
func TestStartupProbeAdmissionResourceExhaustedVariants_19456(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{
			name: "default_limiter",
			msg:  "session scan concurrency limit reached; retry shortly",
		},
		{
			name: "custom_admission_rate_limit",
			msg:  "rate limit exceeded",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errIn := status.Error(codes.ResourceExhausted, tc.msg)
			if !isAdmissionResourceExhausted(errIn) {
				t.Fatalf("isAdmissionResourceExhausted(%q) = false, want true", tc.msg)
			}
			fake := &startupProbeServer19456{statusErr: errIn}
			client := dialStartupProbeServer19456(t, fake)
			resp, err := probeStartup(client, "127.0.0.1:50051")
			if err != nil {
				t.Fatalf("probeStartup(%q) failed: %v, want nil", tc.msg, err)
			}
			if resp == nil || resp.Uptime != "" || resp.ClusterRole != "" || resp.ClusterNodeId != 0 {
				t.Fatalf("probeStartup(%q) resp = %+v, want empty response", tc.msg, resp)
			}
		})
	}
}

// Control cases for probeStartup: healthy responses preserve status fields,
// PermissionDenied keeps #15077's distinct authorization error, and genuine
// reachability, non-admission RPC errors, empty ResourceExhausted, and
// gRPC/HTTP2 transport ResourceExhausted errors all fail closed.
func TestStartupProbeControls_19456(t *testing.T) {
	t.Run("healthy", func(t *testing.T) {
		fake := &startupProbeServer19456{
			statusResp: &pb.GetStatusResponse{
				Uptime:        "12m3s",
				ClusterRole:   "secondary",
				ClusterNodeId: 1,
			},
		}
		client := dialStartupProbeServer19456(t, fake)
		resp, err := probeStartup(client, "127.0.0.1:50051")
		if err != nil {
			t.Fatalf("probeStartup healthy: %v", err)
		}
		if resp.Uptime != "12m3s" || resp.ClusterRole != "secondary" || resp.ClusterNodeId != 1 {
			t.Fatalf("probeStartup healthy resp = %+v, want uptime=12m3s secondary/node1", resp)
		}
	})

	t.Run("permission_denied_15077", func(t *testing.T) {
		fake := &startupProbeServer19456{
			statusErr: status.Error(codes.PermissionDenied, "insufficient permissions"),
		}
		client := dialStartupProbeServer19456(t, fake)
		_, err := probeStartup(client, "127.0.0.1:50051")
		if err == nil {
			t.Fatal("probeStartup PermissionDenied succeeded, want error")
		}
		if !strings.Contains(err.Error(), "cli: access denied by xpfd at 127.0.0.1:50051:") {
			t.Fatalf("PermissionDenied err = %q, want 'cli: access denied by xpfd at ...'", err)
		}
		if strings.Contains(err.Error(), "cannot reach xpfd") {
			t.Fatalf("PermissionDenied err must not blame reachability: %q", err)
		}
	})

	failClosedCases := []struct {
		name string
		code codes.Code
		msg  string
	}{
		{
			name: "unavailable",
			code: codes.Unavailable,
			msg:  "connection refused",
		},
		{
			name: "deadline_exceeded",
			code: codes.DeadlineExceeded,
			msg:  "context deadline exceeded",
		},
		{
			name: "unauthenticated",
			code: codes.Unauthenticated,
			msg:  "missing credentials",
		},
		{
			name: "internal",
			code: codes.Internal,
			msg:  "session count: bpf read failed",
		},
		{
			name: "resource_exhausted_empty_msg",
			code: codes.ResourceExhausted,
			msg:  "",
		},
		{
			name: "resource_exhausted_recv_larger_than_max_19501",
			code: codes.ResourceExhausted,
			msg:  "grpc: received message larger than max (5000000 vs. 4194304)",
		},
		{
			name: "resource_exhausted_send_larger_than_max_19501",
			code: codes.ResourceExhausted,
			msg:  "grpc: trying to send message larger than max (5000000 vs. 4194304)",
		},
		{
			name: "resource_exhausted_message_too_large_19501",
			code: codes.ResourceExhausted,
			msg:  "grpc: message too large (4294967296 bytes)",
		},
		{
			name: "resource_exhausted_message_too_large_mixed_case",
			code: codes.ResourceExhausted,
			msg:  "GRPC: Message Too Large",
		},
		{
			name: "resource_exhausted_http2_rst_stream_flow_control",
			code: codes.ResourceExhausted,
			msg:  "stream terminated by RST_STREAM with error code: FLOW_CONTROL_ERROR",
		},
		{
			name: "resource_exhausted_http2_enhance_your_calm",
			code: codes.ResourceExhausted,
			msg:  "ENHANCE_YOUR_CALM",
		},
		{
			name: "resource_exhausted_http2_received_invalid_frame",
			code: codes.ResourceExhausted,
			msg:  "received invalid frame",
		},
	}

	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			errIn := status.Error(tc.code, tc.msg)
			if isAdmissionResourceExhausted(errIn) {
				t.Fatalf("isAdmissionResourceExhausted(%v) = true, want false", errIn)
			}
			fake := &startupProbeServer19456{statusErr: errIn}
			client := dialStartupProbeServer19456(t, fake)
			_, err := probeStartup(client, "127.0.0.1:50051")
			if err == nil {
				t.Fatalf("probeStartup(%s) succeeded, want fail-closed error", tc.name)
			}
			if !strings.Contains(err.Error(), "cli: cannot reach xpfd at 127.0.0.1:50051:") {
				t.Fatalf("probeStartup(%s) err = %q, want 'cli: cannot reach xpfd at ...'", tc.name, err)
			}
		})
	}
}
