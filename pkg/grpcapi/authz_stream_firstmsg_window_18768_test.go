package grpcapi

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #18768: bound the open-to-first-message window for request-dependent server
// streams so a client that opens a stream and never delivers its first request
// message (or never half-closes) fails cleanly with codes.DeadlineExceeded,
// releases the HTTP/2 stream slot, and lets the #9051 re-auth watcher and
// first-message RecvMsg helper goroutine exit with zero leaks.

func shortenStreamFirstMsgTimeout18768(t *testing.T, d time.Duration) {
	t.Helper()
	prev := streamFirstMsgTimeout18768
	streamFirstMsgTimeout18768 = d
	t.Cleanup(func() { streamFirstMsgTimeout18768 = prev })
}

func waitAtomicEq18768(t *testing.T, label string, v *atomic.Int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for v.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d, want %d (#18768)", label, v.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitZeroAtomic18768(t *testing.T, label string, v *atomic.Int64) {
	t.Helper()
	waitAtomicEq18768(t, label+" (goroutine leaked)", v, 0)
}

// allStreamsStub18768 implements all four server-streaming RPCs on BpfrxService
// so real bufconn tests can verify both never-entered (timeout) and long-lived
// streaming (positive control) without exec'ing ping/traceroute or needing a
// live dataplane.
type allStreamsStub18768 struct {
	pb.UnimplementedBpfrxServiceServer
	entered  atomic.Int32
	pingHold time.Duration
}

func (a *allStreamsStub18768) Ping(_ *pb.PingRequest, stream grpc.ServerStreamingServer[pb.PingResponse]) error {
	a.entered.Add(1)
	if err := stream.Send(&pb.PingResponse{Output: "frame-1"}); err != nil {
		return err
	}
	if a.pingHold > 0 {
		select {
		case <-time.After(a.pingHold):
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
		if err := stream.Send(&pb.PingResponse{Output: "frame-2"}); err != nil {
			return err
		}
	}
	return nil
}

func (a *allStreamsStub18768) Traceroute(_ *pb.TracerouteRequest, stream grpc.ServerStreamingServer[pb.TracerouteResponse]) error {
	a.entered.Add(1)
	return stream.Send(&pb.TracerouteResponse{Output: "hop-1"})
}

func (a *allStreamsStub18768) MonitorInterface(_ *pb.MonitorInterfaceRequest, stream grpc.ServerStreamingServer[pb.MonitorInterfaceResponse]) error {
	a.entered.Add(1)
	return stream.Send(&pb.MonitorInterfaceResponse{})
}

func (a *allStreamsStub18768) MonitorPacketDrop(_ *pb.MonitorPacketDropRequest, stream grpc.ServerStreamingServer[pb.MonitorPacketDropResponse]) error {
	a.entered.Add(1)
	return stream.Send(&pb.MonitorPacketDropResponse{})
}

func bufconnStreamFixture18768(t *testing.T, uid uint32, stub *allStreamsStub18768) (*Server, *grpc.ClientConn) {
	t.Helper()
	usePasswdFixture17175(t)
	s := NewServer("127.0.0.1:0", Config{Store: authzStore5278(t, streamAuthzConfig17175)})
	s.peerLookupFn = fixedPeerUID5278(uid)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(
		grpc.ChainStreamInterceptor(s.principalStreamInterceptor),
		grpc.StatsHandler(&peerAuthStatsHandler{s: s}),
	)
	pb.RegisterBpfrxServiceServer(srv, stub)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return s, conn
}

func TestStreamFirstMsgTimeoutDefault18768(t *testing.T) {
	if streamFirstMsgTimeout18768 != 5*time.Second {
		t.Fatalf("streamFirstMsgTimeout18768 = %v, want 5s default (#18768)", streamFirstMsgTimeout18768)
	}
}

// TestStreamNeverSendsFirstMessageEndsWithDeadlineExceeded18768 opens each
// request-dependent server stream over a real bufconn HTTP/2 transport without
// sending any request message and proves:
//  1. the stream terminates with codes.DeadlineExceeded within the bounded window;
//  2. the handler body is never entered;
//  3. both the #9051 re-auth watcher goroutine and the #18768 bounded-RecvMsg
//     helper goroutine exit cleanly with zero leaks.
func TestStreamNeverSendsFirstMessageEndsWithDeadlineExceeded18768(t *testing.T) {
	shortenStreamReauth9051(t)
	shortenStreamFirstMsgTimeout18768(t, 60*time.Millisecond)

	cases := []struct {
		name   string
		method string
		resp   func() any
	}{
		{"Ping", pb.BpfrxService_Ping_FullMethodName, func() any { return &pb.PingResponse{} }},
		{"Traceroute", pb.BpfrxService_Traceroute_FullMethodName, func() any { return &pb.TracerouteResponse{} }},
		{"MonitorInterface", pb.BpfrxService_MonitorInterface_FullMethodName, func() any { return &pb.MonitorInterfaceResponse{} }},
		{"MonitorPacketDrop", pb.BpfrxService_MonitorPacketDrop_FullMethodName, func() any { return &pb.MonitorPacketDropResponse{} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &allStreamsStub18768{}
			s, conn := bufconnStreamFixture18768(t, uidDiagAllow17175, stub)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			start := time.Now()
			stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, tc.method)
			if err != nil {
				t.Fatalf("NewStream(%s): %v", tc.method, err)
			}
			// Deliberately never call stream.SendMsg or stream.CloseSend.
			err = stream.RecvMsg(tc.resp())
			elapsed := time.Since(start)

			if status.Code(err) != codes.DeadlineExceeded ||
				!strings.Contains(err.Error(), "did not receive its first request message") {
				t.Fatalf("%s: RecvMsg error = %v (code %v), want codes.DeadlineExceeded from #18768 first-message window",
					tc.name, err, status.Code(err))
			}
			// Must finish well under streamWatcherExitBound18761 (2s), proving
			// the watcher exited cleanly rather than being abandoned.
			if elapsed >= time.Second {
				t.Fatalf("%s: stream took %v to end with DeadlineExceeded (want well under 1s for 60ms window)", tc.name, elapsed)
			}
			if got := stub.entered.Load(); got != 0 {
				t.Fatalf("%s: handler entered %d times without a first message", tc.name, got)
			}
			if got := s.streamWatchersActive.Load(); got != 0 {
				t.Fatalf("%s: streamWatchersActive = %d after DeadlineExceeded returned; watcher leaked (#18768)", tc.name, got)
			}
			waitZeroAtomic18768(t, tc.name+" streamFirstMsgRecvActive", &s.streamFirstMsgRecvActive)
		})
	}
}

// TestStreamHalfOpenWithoutCloseSendEndsWithDeadlineExceeded18768 verifies the
// half-open variant: the client sends a DATA frame without END_STREAM (no
// CloseSend), so grpc-go's non-client-streaming RecvMsg stays blocked waiting
// for EOF. The first-message window must still close the stream cleanly.
func TestStreamHalfOpenWithoutCloseSendEndsWithDeadlineExceeded18768(t *testing.T) {
	shortenStreamReauth9051(t)
	shortenStreamFirstMsgTimeout18768(t, 60*time.Millisecond)

	stub := &allStreamsStub18768{}
	s, conn := bufconnStreamFixture18768(t, uidDiagAllow17175, stub)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	// Pass ClientStreams: true on the client side so grpc-go sends the DATA
	// frame WITHOUT END_STREAM (simulating a peer that never half-closes, while
	// the server descriptor still has ClientStreams: false and waits for EOF).
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, pb.BpfrxService_Ping_FullMethodName)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	if err := stream.SendMsg(&pb.PingRequest{Target: "10.98.1.1"}); err != nil {
		t.Fatalf("SendMsg: %v", err)
	}
	// Deliberately omit stream.CloseSend().
	err = stream.RecvMsg(&pb.PingResponse{})
	elapsed := time.Since(start)
	if status.Code(err) != codes.DeadlineExceeded ||
		!strings.Contains(err.Error(), "did not receive its first request message") {
		t.Fatalf("half-open RecvMsg error = %v (code %v), want codes.DeadlineExceeded from #18768 first-message window", err, status.Code(err))
	}
	if elapsed >= time.Second {
		t.Fatalf("half-open stream took %v to end with DeadlineExceeded (want well under 1s for 60ms window; must not rely on 5s client ctx)", elapsed)
	}
	if got := stub.entered.Load(); got != 0 {
		t.Fatalf("handler entered %d times on half-open stream without CloseSend", got)
	}
	if got := s.streamWatchersActive.Load(); got != 0 {
		t.Fatalf("streamWatchersActive = %d after half-open DeadlineExceeded; watcher leaked", got)
	}
	waitZeroAtomic18768(t, "half-open streamFirstMsgRecvActive", &s.streamFirstMsgRecvActive)
}

// TestStreamFirstMessageWithinWindowSurvivesPastTimeout18768 is the positive
// control: delivering the first request message before the first-message
// window expires cancels the first-message timer and lets long-lived streaming
// continue well past the first-message window duration without interruption.
func TestStreamFirstMessageWithinWindowSurvivesPastTimeout18768(t *testing.T) {
	shortenStreamReauth9051(t)
	shortenStreamFirstMsgTimeout18768(t, 60*time.Millisecond)

	// Hold the stream open for > 3.5x the first-message window duration.
	stub := &allStreamsStub18768{pingHold: 220 * time.Millisecond}
	s, conn := bufconnStreamFixture18768(t, uidDiagAllow17175, stub)
	client := pb.NewBpfrxServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stream, err := client.Ping(ctx, &pb.PingRequest{Target: "10.98.1.1"})
	if err != nil {
		t.Fatalf("Ping open: %v", err)
	}
	f1, err := stream.Recv()
	if err != nil || f1.GetOutput() != "frame-1" {
		t.Fatalf("first Recv = (%v, %v), want frame-1", f1, err)
	}
	f2, err := stream.Recv()
	if err != nil || f2.GetOutput() != "frame-2" {
		t.Fatalf("second Recv past first-message window = (%v, %v), want frame-2 (timer must be cancelled after first message)", f2, err)
	}
	if _, err := stream.Recv(); err != io.EOF {
		t.Fatalf("final Recv = %v, want io.EOF", err)
	}
	if got := s.streamWatchersActive.Load(); got != 0 {
		t.Fatalf("streamWatchersActive = %d after clean stream end", got)
	}
	waitZeroAtomic18768(t, "positive-control streamFirstMsgRecvActive", &s.streamFirstMsgRecvActive)
}

// TestStreamRevokedWhileWaitingForFirstMessageUnblocks18768 verifies over a
// real bufconn HTTP/2 transport that if the #9051 watcher revokes a principal
// while RecvMsg is parked waiting for the first message (before
// streamFirstMsgTimeout18768 expires), RecvMsg unblocks promptly, returns
// codes.PermissionDenied, never enters the handler, and exits BOTH the watcher
// goroutine and the bounded-RecvMsg helper goroutine cleanly.
func TestStreamRevokedWhileWaitingForFirstMessageUnblocks18768(t *testing.T) {
	shortenStreamReauth9051(t)
	// Keep the first-message window long so revocation must be what ends it.
	shortenStreamFirstMsgTimeout18768(t, 5*time.Second)

	stub := &allStreamsStub18768{}
	s, conn := bufconnStreamFixture18768(t, uidDiagAllow17175, stub)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, pb.BpfrxService_Ping_FullMethodName)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	// Wait until the server is parked inside recvFirstBounded's helper goroutine.
	waitAtomicEq18768(t, "streamFirstMsgRecvActive parked", &s.streamFirstMsgRecvActive, 1)

	errc := make(chan error, 1)
	go func() {
		errc <- stream.RecvMsg(&pb.PingResponse{})
	}()

	// Revoke allowuser's login class wholesale while RecvMsg is blocked
	// (removing the user from login config causes the open-time coarse floor
	// re-check on the #9051 tick to deny the principal).
	const revokedCfg = `
system {
    host-name authz-18768;
}
`
	start := time.Now()
	if err := s.store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := s.store.LoadOverride(revokedCfg); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := s.store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s.store.ExitConfigure()

	select {
	case err := <-errc:
		elapsed := time.Since(start)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("mid-wait revocation returned %v (code %v), want codes.PermissionDenied", err, status.Code(err))
		}
		if elapsed >= time.Second {
			t.Fatalf("mid-wait revocation took %v (want well under 1s, before the 5s first-message timeout)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not unblock promptly on mid-wait revocation before the 5s first-message timeout")
	}
	if got := stub.entered.Load(); got != 0 {
		t.Fatalf("handler entered %d times on mid-wait revoked stream", got)
	}
	if got := s.streamWatchersActive.Load(); got != 0 {
		t.Fatalf("streamWatchersActive = %d after revocation return", got)
	}
	waitZeroAtomic18768(t, "revoked-while-waiting streamFirstMsgRecvActive", &s.streamFirstMsgRecvActive)
}
