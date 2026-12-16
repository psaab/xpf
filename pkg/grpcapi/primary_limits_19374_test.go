package grpcapi

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func startPrimaryRawTestServer19374(t *testing.T, cfg Config) (*Server, string) {
	t.Helper()
	s := NewServer("127.0.0.1:0", cfg)
	addr := serveAndWait(t, s)
	return s, addr
}

func waitAllVerdicts19374(c *rawFabricH2Client19221, streamIDs []uint32, timeout time.Duration) (map[uint32]*rawStreamVerdict19221, error) {
	want := make(map[uint32]*rawStreamVerdict19221, len(streamIDs))
	done := make(map[uint32]bool, len(streamIDs))
	for _, sid := range streamIDs {
		want[sid] = &rawStreamVerdict19221{}
	}
	deadline := time.Now().Add(timeout)
	for len(done) < len(streamIDs) {
		_ = c.conn.SetReadDeadline(deadline)
		f, err := c.framer.ReadFrame()
		if err != nil {
			return want, err
		}
		switch fr := f.(type) {
		case *http2.WindowUpdateFrame:
			if v, ok := want[fr.StreamID]; ok {
				v.streamWin += uint64(fr.Increment)
			}
		case *http2.HeadersFrame:
			v, ok := want[fr.StreamID]
			if !ok {
				continue
			}
			fields, err := c.hpackDec.DecodeFull(fr.HeaderBlockFragment())
			if err != nil {
				return want, err
			}
			for _, hf := range fields {
				switch hf.Name {
				case "grpc-status":
					if n, err := strconv.Atoi(hf.Value); err == nil {
						v.gotStatus = true
						v.grpcStatus = codes.Code(n)
					}
				case "grpc-message":
					v.grpcMessage = hf.Value
				}
			}
			if v.gotStatus && fr.StreamEnded() {
				done[fr.StreamID] = true
			}
		case *http2.RSTStreamFrame:
			if v, ok := want[fr.StreamID]; ok {
				v.gotRST = true
				v.rstCode = fr.ErrCode
				done[fr.StreamID] = true
			}
		case *http2.GoAwayFrame:
			for _, sid := range streamIDs {
				if !done[sid] {
					want[sid].gotGoAway = true
					want[sid].goAwayCode = fr.ErrCode
					done[sid] = true
				}
			}
		case *http2.PingFrame:
			if !fr.IsAck() {
				_ = c.framer.WritePing(true, fr.Data)
			}
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = c.framer.WriteSettingsAck()
			}
		}
	}
	return want, nil
}

func tryHoldPreface19374(t *testing.T, addr, srcIP string) (*http2.ClientConn, net.Conn, bool) {
	t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second}
	if srcIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(srcIP)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(c)
	if err != nil {
		_ = c.Close()
		return nil, nil, false
	}
	return cc, c, true
}

func waitUntil19374(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// TestPrimaryPreBody16MiBStallRejectedBeforeBuffering19374 is the decisive
// Leg-1 regression for #19374: raw HTTP/2 HEADERS + partial 16 MiB unary gRPC
// frames from a class-less, unattributed, or coarse-ineligible UID must return
// PermissionDenied immediately at header time (via primaryInTapHandle) BEFORE
// recvAndDecompress grants a 16 MiB stream WINDOW_UPDATE or buffers body bytes.
//
// RED-on-revert: removing grpc.InTapHandle(s.primaryInTapHandle) from
// buildPrimaryServer causes grpc-go to grant stream WINDOW_UPDATEs up to 16 MiB
// and block forever in recvAndDecompress without returning PermissionDenied.
func TestPrimaryPreBody16MiBStallRejectedBeforeBuffering19374(t *testing.T) {
	usePasswdFixture5278(t)

	cases := []struct {
		name   string
		lookup func(net.Addr, net.Addr) authz.PeerIdentity
		method string
	}{
		{
			name:   "classless-stranger-GetStatus",
			lookup: fixedPeerUID5278(authzUIDStranger),
			method: pb.BpfrxService_GetStatus_FullMethodName,
		},
		{
			name: "unattributed-peer-Load",
			lookup: func(net.Addr, net.Addr) authz.PeerIdentity {
				return authz.PeerIdentity{Local: true, Detail: "local peer has no established socket"}
			},
			method: pb.BpfrxService_Load_FullMethodName,
		},
		{
			name:   "read-only-Load-rejected-prebody",
			lookup: fixedPeerUID5278(authzUIDReadOnly),
			method: pb.BpfrxService_Load_FullMethodName,
		},
		{
			name:   "read-only-SystemAction-rejected-prebody",
			lookup: fixedPeerUID5278(authzUIDReadOnly),
			method: pb.BpfrxService_SystemAction_FullMethodName,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, addr := startPrimaryRawTestServer19374(t, Config{
				Store:        authzStore5278(t, authzConfig5278),
				PeerLookupFn: tc.lookup,
			})
			c := dialRawFabricH219221(t, addr)
			defer c.close()

			if !c.hasServerMaxHdrList || c.serverMaxHeaderList != uint32(primaryMaxHeaderListSize) {
				t.Fatalf("primary SETTINGS_MAX_HEADER_LIST_SIZE = %d (present=%v), want %d",
					c.serverMaxHeaderList, c.hasServerMaxHdrList, primaryMaxHeaderListSize)
			}

			const streams = 8
			partialPayload := make([]byte, 1024)
			streamIDs := make([]uint32, 0, streams)
			for i := range streams {
				sid := uint32(1 + 2*i)
				streamIDs = append(streamIDs, sid)
				c.openStream(sid, tc.method, nil, false)
				// Declare a full 16 MiB unary frame but send only 1 KiB without END_STREAM.
				// Ignoring write errors if the server already reset the stream.
				_ = c.writeGRPCMessagePrefix(sid, maxRecvMsgSize, partialPayload, false)
			}

			verdicts, err := waitAllVerdicts19374(c, streamIDs, 3*time.Second)
			if err != nil {
				t.Fatalf("waitAllVerdicts failed (server stalled buffering 16 MiB body?): %v", err)
			}
			for _, sid := range streamIDs {
				v := verdicts[sid]
				if !v.gotStatus || v.grpcStatus != codes.PermissionDenied {
					t.Fatalf("stream %d: verdict = %+v, want grpc-status PermissionDenied at header time", sid, v)
				}
				if !strings.Contains(strings.ToLower(v.grpcMessage), "permission") {
					t.Errorf("stream %d: grpc-message %q does not report permission denial", sid, v.grpcMessage)
				}
				if v.streamWin != 0 {
					t.Fatalf("stream %d: server granted %d bytes of stream WINDOW_UPDATE before rejecting (expected 0)", sid, v.streamWin)
				}
			}
		})
	}

	t.Run("oversized-headers-rejected-before-tap", func(t *testing.T) {
		_, addr := startPrimaryRawTestServer19374(t, Config{
			Store:        authzStore5278(t, authzConfig5278),
			PeerLookupFn: fixedPeerUID5278(authzUIDStranger),
		})
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		bigVal := strings.Repeat("x", 8192)
		extra := make([]hpack.HeaderField, 0, 12)
		for i := range 12 {
			extra = append(extra, hpack.HeaderField{
				Name:  "x-pad-" + itoa(i),
				Value: bigVal,
			})
		}
		// Send WITHOUT END_STREAM so a server that failed to enforce
		// MaxHeaderListSize would stall waiting for body instead of rejecting.
		c.openStreamFields(1, pb.BpfrxService_GetStatus_FullMethodName, extra, false)
		v, err := c.waitVerdict(1, 2*time.Second)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("oversized >64 KiB header list timed out instead of being rejected: %v", err)
			}
			// Connection closed / reset by server on header limit violation is a rejection.
			return
		}
		if !v.gotRST && !v.gotGoAway {
			t.Fatalf("oversized >64 KiB header list was not rejected with RST_STREAM/GOAWAY before tap: %+v", v)
		}
	})
}

// TestPrimaryTapAdmissibleSoundnessAndCustomClasses19374 proves primaryInTapHandle
// never over-denies any custom or predefined class that authorizeRPCContext would
// admit across every served RPC, including multiplexed ShowText / SystemAction /
// Complete with single-permission custom classes.
func TestPrimaryTapAdmissibleSoundnessAndCustomClasses19374(t *testing.T) {
	usePasswdFixture5278(t)

	const customCfg = `
system {
    host-name custom-tap-test;
    login {
        class control-only {
            permissions control;
        }
        class config-only {
            permissions configure;
        }
        class clear-only {
            permissions clear;
        }
        user opsuser {
            class control-only;
        }
        user opuser {
            class config-only;
        }
        user adminuser {
            class clear-only;
        }
    }
}
`
	store := authzStore5278(t, customCfg)

	// Custom control-only class (no PermView) must still reach ShowText test-policy:
	// and SystemAction{request-dhcp-renew}, while being rejected pre-body on Load.
	cCtrl := runPrimaryListener(t, Config{
		Store:        store,
		PeerLookupFn: fixedPeerUID5278(authzUIDReadOnly), // opsuser -> control-only
	})
	ctx := callCtx(t)
	_, err := cCtrl.ShowText(ctx, &pb.ShowTextRequest{Topic: "test-policy:from=trust,to=untrust,src=10.0.1.1,dst=10.0.2.1,proto=tcp,port=443"})
	assertNotDenied(t, "control-only ShowText{test-policy}", err)
	_, err = cCtrl.ShowText(ctx, &pb.ShowTextRequest{Topic: "version"})
	assertDenied(t, "control-only ShowText{version}", err)
	_, err = cCtrl.Load(ctx, &pb.LoadRequest{Content: "system { host-name x; }"})
	assertDenied(t, "control-only Load", err)

	// Custom config-only class (no PermView) must still reach Complete{ConfigMode: true}
	// while Complete{ConfigMode: false} is denied by principalUnaryInterceptor.
	cCfg := runPrimaryListener(t, Config{
		Store:        store,
		PeerLookupFn: fixedPeerUID5278(authzUIDOperator), // opuser -> config-only
	})
	_, err = cCfg.Complete(ctx, &pb.CompleteRequest{Line: "set ", ConfigMode: true})
	assertNotDenied(t, "config-only Complete{ConfigMode:true}", err)
	_, err = cCfg.Complete(ctx, &pb.CompleteRequest{Line: "show ", ConfigMode: false})
	assertDenied(t, "config-only Complete{ConfigMode:false}", err)

	// Custom clear-only class holds no ShowText permission and must be rejected
	// pre-body by primaryTapAdmissible on ShowText, while ClearCounters is admitted.
	cClr := runPrimaryListener(t, Config{
		Store:        store,
		PeerLookupFn: fixedPeerUID5278(authzUIDSuperuser), // adminuser -> clear-only
	})
	_, err = cClr.ClearCounters(ctx, &pb.ClearCountersRequest{})
	assertNotDenied(t, "clear-only ClearCounters", err)
	_, err = cClr.ShowText(ctx, &pb.ShowTextRequest{Topic: "version"})
	assertDenied(t, "clear-only ShowText", err)

	// Exhaustive soundness check over every served method: for each single-permission
	// class, if methodPermission(full, nil) admits it, primaryTapAdmissible must too.
	cfg := store.ActiveConfig()
	singleClasses := []string{"control-only", "config-only", "clear-only", "read-only", "operator", "super-user"}
	for _, class := range singleClasses {
		p := authz.Principal{Source: authz.SourcePeerUID, UID: 9999, Username: "u", Class: class}
		for _, shortName := range serviceMethodNames(t) {
			full := "/" + pb.BpfrxService_ServiceDesc.ServiceName + "/" + shortName
			reqPerm, _ := methodPermission(full, nil)
			if authz.Authorize(cfg, p, reqPerm) == nil {
				if _, ok := primaryTapAdmissible(cfg, p, full); !ok {
					t.Errorf("primaryTapAdmissible(%s, %s) = false, but authz.Authorize(nil req) admitted it", class, full)
				}
			}
		}
	}
}

// TestPrimaryUnaryBodyReceiveTimeout19374 proves that even an authorized caller
// stalling a partial 16 MiB unary frame without END_STREAM is aborted with
// DeadlineExceeded by primaryBodyReceiveTimeout, while an active streaming RPC
// (MonitorInterface) disarms the timer immediately and runs past 2x the timeout.
func TestPrimaryUnaryBodyReceiveTimeout19374(t *testing.T) {
	usePasswdFixture5278(t)
	orig := primaryBodyReceiveTimeout
	primaryBodyReceiveTimeout = 150 * time.Millisecond
	t.Cleanup(func() { primaryBodyReceiveTimeout = orig })

	_, addr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: fixedPeerUID5278(authzUIDReadOnly),
	})

	// Stalled partial 16 MiB unary body from authorized read-only caller must abort.
	c := dialRawFabricH219221(t, addr)
	defer c.close()
	c.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := c.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 256), false); err != nil {
		t.Fatalf("writeGRPCMessagePrefix: %v", err)
	}
	v, err := c.waitVerdict(1, 3*time.Second)
	if err != nil {
		t.Fatalf("stalled authorized unary stream was not aborted by primaryBodyReceiveTimeout: %v", err)
	}
	if !((v.gotStatus && v.grpcStatus == codes.DeadlineExceeded) || v.gotRST) {
		t.Fatalf("stalled unary verdict = %+v, want DeadlineExceeded or RST_STREAM", v)
	}

	// Negative control 1: MonitorInterface stream from the same authorized caller
	// disarms primaryBodyReceiveTimeout on entry and survives > 2x the timeout.
	client := dialPrimary(t, addr)
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	stream, err := client.MonitorInterface(sctx, &pb.MonitorInterfaceRequest{})
	if err != nil {
		t.Fatalf("MonitorInterface open: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("MonitorInterface first Recv: %v", err)
	}
	// Receive a second periodic frame (~1s later, > 6x the 150ms body timeout).
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("MonitorInterface second Recv after >2x primaryBodyReceiveTimeout: %v", err)
	}

	// Negative control 2: a slow unary handler (CommitFn taking >2.5x the shrunk
	// 150ms primaryBodyReceiveTimeout) must NOT be cancelled because
	// principalUnaryInterceptor disarms the pre-body timer immediately after
	// recvAndDecompress completes.
	slowStore := authzStore5278(t, authzConfig5278)
	_, slowAddr := startPrimaryRawTestServer19374(t, Config{
		Store:        slowStore,
		PeerLookupFn: fixedPeerUID5278(0),
		CommitFn: func(ctx context.Context, _ configstore.CommitAuthority, _ string) (*config.Config, error) {
			timer := time.NewTimer(375 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-timer.C:
				return slowStore.ActiveConfig(), nil
			}
		},
	})
	slowClient := dialPrimary(t, slowAddr)
	if _, err := slowClient.EnterConfigure(callCtx(t), &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("slow unary EnterConfigure: %v", err)
	}
	if _, err := slowClient.Commit(callCtx(t), &pb.CommitRequest{}); err != nil {
		t.Fatalf("slow unary Commit cancelled after body disarm: %v", err)
	}
}

// TestPrimaryConnBoundPerUIDAndRootReserve19374 is the decisive Leg-2 regression:
//   - A single non-root UID flooding preface-only connections is capped at
//     primaryMaxConnsPerUID with immediate refusals counted in PrimaryConnRefusals.
//   - While that UID is at its cap, another non-root UID still connects cleanly.
//   - When multiple non-root UIDs saturate the non-root ceiling (total - rootReserve),
//     further non-root connections are refused, while root (UID 0) STILL connects
//     and runs RPCs using primaryRootReserve without starvation.
//   - Closing all connections releases every slot back to 0 (no slot leak).
//
// RED-on-revert: unwrapping primaryBoundListener / removing primaryPeerCreds lets
// UID 4245 hold all 7 connections, keeps PrimaryConnRefusals == 0, and fails the cap.
func TestPrimaryConnBoundPerUIDAndRootReserve19374(t *testing.T) {
	usePasswdFixture5278(t)

	const (
		total        = 8
		rootReserve  = 2
		perUID       = 3
		unattributed = 2
		headroom     = 4
	)

	// Map distinct loopback source IPs to distinct UIDs so one host drives
	// multiple local UIDs + root through real TCP connections.
	peerBySrcIP := map[string]authz.PeerIdentity{
		"127.0.0.2": {UID: authzUIDStranger, OK: true, Local: true},
		"127.0.0.3": {UID: authzUIDReadOnly, OK: true, Local: true},
		"127.0.0.4": {UID: authzUIDOperator, OK: true, Local: true},
		"127.0.0.1": {UID: 0, OK: true, Local: true},
	}

	s := NewServer("127.0.0.1:0", Config{
		Store: authzStore5278(t, authzConfig5278),
		PeerLookupFn: func(client, _ net.Addr) authz.PeerIdentity {
			ip := fabricRemoteIP(client).String()
			if id, ok := peerBySrcIP[ip]; ok {
				return id
			}
			return authz.PeerIdentity{Local: true, Detail: "unmapped test source " + ip}
		},
	})
	s.setPrimaryConnGate(newPrimaryConnGate(total, rootReserve, perUID, unattributed, headroom))
	addr := serveAndWait(t, s)

	// Phase 0: unattributed (!OK) peer connections (127.0.0.5) are bounded at
	// primaryMaxConnsUnattributed (2) before closing them for the UID phases.
	unattribRaws := make([]net.Conn, 0, unattributed+2)
	unattribUsable := 0
	for range unattributed + 2 {
		if cc, raw, ok := tryHoldPreface19374(t, addr, "127.0.0.5"); ok {
			unattribRaws = append(unattribRaws, raw)
			if ccUsable16478(cc) {
				unattribUsable++
			}
		}
	}
	if unattribUsable != unattributed {
		for _, r := range unattribRaws {
			_ = r.Close()
		}
		t.Fatalf("unattributed usable conns = %d, want %d (unattributed cap)", unattribUsable, unattributed)
	}
	if !waitUntil19374(3*time.Second, func() bool {
		return s.PrimaryConnActive() == unattributed && s.PrimaryConnRefusals() >= 2
	}) {
		for _, r := range unattribRaws {
			_ = r.Close()
		}
		t.Fatalf("after unattributed burst: active=%d refusals=%d, want active=%d refusals>=2",
			s.PrimaryConnActive(), s.PrimaryConnRefusals(), unattributed)
	}
	for _, r := range unattribRaws {
		_ = r.Close()
	}
	if !waitUntil19374(3*time.Second, func() bool { return s.PrimaryConnActive() == 0 }) {
		t.Fatalf("PrimaryConnActive = %d after draining unattributed conns, want 0", s.PrimaryConnActive())
	}
	baseRefusals := s.PrimaryConnRefusals()

	// Phase 1: class-less UID 4245 (127.0.0.2) floods 7 preface-only connections.
	// Only perUID (3) may be admitted; the remaining 4 are refused.
	const floodCount = perUID + 4
	u1Held := make([]*http2.ClientConn, 0, floodCount)
	u1Raws := make([]net.Conn, 0, floodCount)
	for range floodCount {
		if cc, raw, ok := tryHoldPreface19374(t, addr, "127.0.0.2"); ok {
			u1Held = append(u1Held, cc)
			u1Raws = append(u1Raws, raw)
		}
	}
	defer func() {
		for _, r := range u1Raws {
			_ = r.Close()
		}
	}()

	usable := 0
	for _, cc := range u1Held {
		if ccUsable16478(cc) {
			usable++
		}
	}
	if usable != perUID {
		t.Fatalf("UID 4245 usable preface-only conns = %d, want %d (per-UID cap)", usable, perUID)
	}
	if !waitUntil19374(3*time.Second, func() bool {
		return s.PrimaryConnActive() == perUID && s.PrimaryConnRefusals() >= baseRefusals+floodCount-perUID
	}) {
		t.Fatalf("after UID 4245 flood: active=%d refusals=%d, want active=%d refusals>=%d",
			s.PrimaryConnActive(), s.PrimaryConnRefusals(), perUID, baseRefusals+floodCount-perUID)
	}

	// Phase 2: while UID 4245 is at its cap, authorized UID 4242 (127.0.0.3)
	// connects cleanly and fills its own 3 slots (bringing non-root total to 6 = total-rootReserve).
	u2Raws := make([]net.Conn, 0, perUID)
	for range perUID {
		cc, raw, ok := tryHoldPreface19374(t, addr, "127.0.0.3")
		if !ok || !ccUsable16478(cc) {
			if raw != nil {
				_ = raw.Close()
			}
			t.Fatalf("UID 4242 connection refused while UID 4245 was capped (cross-UID starvation)")
		}
		u2Raws = append(u2Raws, raw)
	}
	defer func() {
		for _, r := range u2Raws {
			_ = r.Close()
		}
	}()
	if got, want := s.PrimaryConnActive(), int64(total-rootReserve); got != want {
		t.Fatalf("active after 2 non-root UIDs = %d, want %d (total - rootReserve)", got, want)
	}

	// Phase 3: non-root pool is full (6/6). A third non-root UID 4243 (127.0.0.4)
	// MUST be refused so the rootReserve tail stays intact.
	beforeRefusals := s.PrimaryConnRefusals()
	if u3CC, u3Raw, ok := tryHoldPreface19374(t, addr, "127.0.0.4"); ok {
		defer u3Raw.Close()
		if ccUsable16478(u3CC) {
			t.Fatal("third non-root UID admitted into rootReserve slots")
		}
	}
	if !waitUntil19374(3*time.Second, func() bool { return s.PrimaryConnRefusals() > beforeRefusals }) {
		t.Fatalf("non-root refusal into rootReserve was not counted (refusals=%d)", s.PrimaryConnRefusals())
	}

	// Phase 4: root (UID 0, 127.0.0.1) MUST still connect and serve RPCs using rootReserve!
	dialFrom := func(srcIP string) (*grpc.ClientConn, pb.BpfrxServiceClient) {
		conn, err := grpc.NewClient(addr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
				d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)}}
				return d.DialContext(ctx, "tcp", target)
			}),
		)
		if err != nil {
			t.Fatalf("dial from %s: %v", srcIP, err)
		}
		return conn, pb.NewBpfrxServiceClient(conn)
	}

	rootConn1, rootClient1 := dialFrom("127.0.0.1")
	defer rootConn1.Close()
	if _, err := rootClient1.GetStatus(callCtx(t), &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("root GetStatus failed while non-root pool was saturated: %v", err)
	}
	rootConn2, rootClient2 := dialFrom("127.0.0.1")
	defer rootConn2.Close()
	if _, err := rootClient2.GetStatus(callCtx(t), &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("second root GetStatus failed inside rootReserve: %v", err)
	}
	if got := s.PrimaryConnActive(); got != total {
		t.Fatalf("active with non-root(6) + root(2) = %d, want %d", got, total)
	}

	// Phase 5: close all connections and assert every slot returns to 0.
	_ = rootConn1.Close()
	_ = rootConn2.Close()
	for _, r := range u2Raws {
		_ = r.Close()
	}
	for _, r := range u1Raws {
		_ = r.Close()
	}
	if !waitUntil19374(5*time.Second, func() bool { return s.PrimaryConnActive() == 0 }) {
		t.Fatalf("PrimaryConnActive = %d after draining all connections, want 0 (slot leak)", s.PrimaryConnActive())
	}
}

// TestPrimaryConnBoundAbsorbsRawRefusalAndValidatesGate19374 pins the serve-loop
// contract (#19277) — raw-cap refusals loop inside Accept() rather than returning
// a Temporary() error — plus invalid-constructor panics (#17687) and double-Close
// idempotence.
func TestPrimaryConnBoundAbsorbsRawRefusalAndValidatesGate19374(t *testing.T) {
	for _, tc := range []struct {
		name                                           string
		limit, rootReserve, perUID, unattrib, headroom int
	}{
		{"zero-limit", 0, 1, 1, 1, 0},
		{"zero-reserve", 4, 0, 1, 1, 0},
		{"reserve-exceeds-limit", 4, 5, 1, 1, 0},
		{"zero-peruid", 4, 1, 0, 1, 0},
		{"zero-unattrib", 4, 1, 1, 0, 0},
		{"negative-headroom", 4, 1, 1, 1, -1},
	} {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("newPrimaryConnGate(%d,%d,%d,%d,%d) did not panic",
						tc.limit, tc.rootReserve, tc.perUID, tc.unattrib, tc.headroom)
				}
			}()
			_ = newPrimaryConnGate(tc.limit, tc.rootReserve, tc.perUID, tc.unattrib, tc.headroom)
		})
	}

	// Raw-limit refusal absorbs internally inside Accept() and closes excess conn
	// immediately without returning a Temporary() error.
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer inner.Close()
	g := newPrimaryConnGate(1, 1, 1, 1, 0) // rawLimit == 1
	bl := &primaryBoundedListener{Listener: inner, gate: g}

	c1, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	defer c1.Close()
	acc1, err := bl.Accept()
	if err != nil {
		t.Fatalf("first Accept: %v", err)
	}
	defer acc1.Close()

	// Pin attachPeerSlot guards: first attach succeeds, second attach on the
	// same live conn is refused (no overwrite leak), and attaching after Close
	// is refused.
	gc1, ok := acc1.(*primaryGatedConn)
	if !ok {
		t.Fatalf("Accept returned %T, want *primaryGatedConn", acc1)
	}
	peerSlot, _, acquired := g.tryAcquirePeer(authz.PeerIdentity{UID: 0, OK: true, Local: true})
	if !acquired {
		t.Fatal("tryAcquirePeer(uid 0) failed on empty gate")
	}
	if !gc1.attachPeerSlot(peerSlot) {
		t.Fatal("first attachPeerSlot failed on open primaryGatedConn")
	}
	if gc1.attachPeerSlot(primaryPeerSlot{acquired: true, root: true, attrib: true}) {
		t.Fatal("second attachPeerSlot succeeded on already-attached primaryGatedConn")
	}

	// Start a second Accept in the background while slot 1 is held: dial2 must be
	// refused and closed internally, and Accept must stay blocked until slot 1 frees
	// and dial3 arrives (proving no Temporary error returned!).
	type acceptRes struct {
		c   net.Conn
		err error
	}
	nextCh := make(chan acceptRes, 1)
	go func() {
		c, err := bl.Accept()
		nextCh <- acceptRes{c, err}
	}()

	c2, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("refused raw conn was still readable; Accept did not close excess immediately")
	}
	if !waitUntil19374(3*time.Second, func() bool { return g.refusalsCount() == 1 }) {
		t.Fatalf("raw refusal count = %d, want 1", g.refusalsCount())
	}
	select {
	case res := <-nextCh:
		t.Fatalf("Accept returned on refusal (%v, %v) instead of looping internally", res.c, res.err)
	default:
	}

	// Double-Close acc1 releases both raw and peer slots exactly once; attaching
	// after Close is refused, and dial3 is now admitted cleanly.
	_ = acc1.Close()
	_ = acc1.Close()
	if got := g.rawActive.Load(); got != 0 {
		t.Fatalf("rawActive after double Close = %d, want 0", got)
	}
	if got := g.activeCount(); got != 0 {
		t.Fatalf("peer active after double Close = %d, want 0", got)
	}
	if gc1.attachPeerSlot(primaryPeerSlot{acquired: true, root: true, attrib: true}) {
		t.Fatal("attachPeerSlot succeeded on closed primaryGatedConn")
	}

	c3, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatalf("dial3: %v", err)
	}
	defer c3.Close()
	select {
	case res := <-nextCh:
		if res.err != nil {
			t.Fatalf("Accept after slot release failed: %v", res.err)
		}
		_ = res.c.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not admit dial3 after slot freed")
	}
}

// TestPrimaryIdleReapingPreservesConfigLockAndStreams19374 is the decisive Leg-3
// regression:
//   - Idle connections with no active RPC/stream and no config lock are reaped
//     after primaryMaxConnectionIdle.
//   - A CLI connection holding an active config lock (EnterConfigure + staged Set)
//     is PRESERVED across multiple idle intervals without losing its connection,
//     lock, or staged edits.
//   - An active streaming RPC (MonitorInterface) is PRESERVED across idle intervals.
//   - Once the CLI calls ExitConfigure (releasing its config lock) and sits idle,
//     that connection IS reaped cleanly too.
//
// RED-on-revert: removing primaryIdleStatsHandler leaves idle preface-only
// connections alive forever; replacing it with blind grpc.KeepaliveParams
// MaxConnectionIdle tears down the idle configure session and wipes Dirty/InConfigMode.
func TestPrimaryIdleReapingPreservesConfigLockAndStreams19374(t *testing.T) {
	usePasswdFixture5278(t)
	origIdle := primaryMaxConnectionIdle
	primaryMaxConnectionIdle = 500 * time.Millisecond
	t.Cleanup(func() { primaryMaxConnectionIdle = origIdle })

	s, addr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: fixedPeerUID5278(0),
	})

	// 1. CLI session B enters configure mode and stages an edit, then goes idle.
	var (
		mu          sync.Mutex
		cliRawConns []net.Conn
	)
	cliConn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			c, dialErr := (&net.Dialer{}).DialContext(ctx, "tcp", target)
			if dialErr == nil {
				mu.Lock()
				cliRawConns = append(cliRawConns, c)
				mu.Unlock()
			}
			return c, dialErr
		}),
	)
	if err != nil {
		t.Fatalf("dial CLI: %v", err)
	}
	defer cliConn.Close()
	cli := pb.NewBpfrxServiceClient(cliConn)

	if _, err := cli.EnterConfigure(callCtx(t), &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := cli.Set(callCtx(t), &pb.SetRequest{Input: "set system host-name idle-preserved"}); err != nil {
		t.Fatalf("Set: %v", err)
	}

	// 2. Active MonitorInterface stream C opens and stays open.
	monConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial monitor: %v", err)
	}
	defer monConn.Close()
	monCtx, monCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer monCancel()
	monStream, err := pb.NewBpfrxServiceClient(monConn).MonitorInterface(monCtx, &pb.MonitorInterfaceRequest{})
	if err != nil {
		t.Fatalf("MonitorInterface: %v", err)
	}
	if _, err := monStream.Recv(); err != nil {
		t.Fatalf("MonitorInterface initial Recv: %v", err)
	}

	// 3. Causal clock proof (no bare sleep): open TWO sequential idle preface-only
	// connections AFTER CLI B went idle, and wait for EACH to be reaped by
	// primaryMaxConnectionIdle. Do NOT send PINGs inside the poll loop (sending
	// repeated pings with no active stream triggers grpc-go's ping-strike killer
	// rather than exercising the idle reaper); check State().Closed and
	// PrimaryConnActive() locally so the connection stays genuinely silent until
	// the server reaps it.
	if got := s.PrimaryConnActive(); got != 2 {
		t.Fatalf("PrimaryConnActive with CLI B + monitor C = %d, want 2", got)
	}
	for i := range 2 {
		idleCC, idleRaw := holdPrefaceOnly16478(t, addr, "")
		if !ccUsable16478(idleCC) {
			_ = idleRaw.Close()
			t.Fatalf("idle probe %d was not usable immediately after handshake", i)
		}
		reaped := waitUntil19374(4*time.Second, func() bool {
			return idleCC.State().Closed && s.PrimaryConnActive() == 2
		})
		_ = idleRaw.Close()
		if !reaped {
			t.Fatalf("idle preface-only connection %d was not reaped after primaryMaxConnectionIdle=%v", i, primaryMaxConnectionIdle)
		}
	}

	// 4. CLI B MUST still be on its ORIGINAL TCP connection with its config lock
	// and staged edits completely intact!
	st, err := cli.GetConfigModeStatus(callCtx(t), &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("GetConfigModeStatus after 2 idle windows: %v", err)
	}
	if !st.GetInConfigMode() || !st.GetDirty() {
		t.Fatalf("active CLI config-lock session was lost during idle reaping: InConfigMode=%v Dirty=%v, want both true",
			st.GetInConfigMode(), st.GetDirty())
	}
	mu.Lock()
	dialCount := len(cliRawConns)
	mu.Unlock()
	if dialCount != 1 {
		t.Fatalf("CLI connection re-dialed %d times (want 1); server closed the active config-lock connection", dialCount)
	}

	// 5. MonitorInterface stream C MUST still be alive and delivering frames!
	if _, err := monStream.Recv(); err != nil {
		t.Fatalf("MonitorInterface stream was severed during idle reaping: %v", err)
	}
	monCancel()
	_ = monConn.Close()

	// 6. Now CLI B explicitly exits configure mode (releases its config lock) and
	// goes idle. Its underlying TCP connection must NOW be reaped!
	if _, err := cli.ExitConfigure(callCtx(t), &pb.ExitConfigureRequest{}); err != nil {
		t.Fatalf("ExitConfigure: %v", err)
	}
	if !waitUntil19374(4*time.Second, func() bool { return s.PrimaryConnActive() == 0 }) {
		t.Fatalf("PrimaryConnActive = %d after ExitConfigure + idle window, want 0 (post-exit idle conn not reaped)",
			s.PrimaryConnActive())
	}
}

// TestPrimaryIdleReapTapMutualExclusion19374 deterministically pins the
// synchronization contract between onIdleTick() and primaryInTapHandle's
// onTapStream(): racing an idle reap against an arriving authorized RPC (e.g.
// EnterConfigure) can NEVER both admit the stream AND close the connection.
func TestPrimaryIdleReapTapMutualExclusion19374(t *testing.T) {
	store := authzStore5278(t, authzConfig5278)
	s := NewServer("127.0.0.1:0", Config{Store: store})

	const iters = 500
	var tapWon, reapWon int
	for i := range iters {
		var closedMu sync.Mutex
		closed := false
		ic := &primaryIdleConn{
			s:            s,
			sessionID:    "conn-race-" + itoa(i),
			idleTimeout:  time.Minute,
			lastActivity: time.Now().Add(-2 * time.Minute),
			closeConn: func() error {
				closedMu.Lock()
				closed = true
				closedMu.Unlock()
				return nil
			},
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var admitted bool
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			ic.onIdleTick()
		}()
		go func() {
			defer wg.Done()
			<-start
			admitted = ic.onTapStream()
		}()
		close(start)
		wg.Wait()
		ic.onConnEnd()

		closedMu.Lock()
		wasClosed := closed
		closedMu.Unlock()

		if admitted && wasClosed {
			t.Fatalf("iter %d: BOTH onTapStream admitted AND onIdleTick closed the connection (race breaks EnterConfigure)", i)
		}
		if !admitted && !wasClosed {
			t.Fatalf("iter %d: NEITHER onTapStream admitted NOR onIdleTick closed", i)
		}
		if admitted {
			tapWon++
		} else {
			reapWon++
		}
	}
	t.Logf("mutual exclusion held across %d races (tapWon=%d, reapWon=%d)", iters, tapWon, reapWon)

	// Once idle reap commits (ended=true), primaryInTapHandle must reject an
	// arriving authorized RPC (EnterConfigure) with codes.Unavailable before
	// stream registration.
	endedIC := &primaryIdleConn{s: s, sessionID: "conn-ended", ended: true}
	ctx := context.WithValue(ctxWithPeerUID(0), primaryIdleConnKey{}, endedIC)
	_, err := s.primaryInTapHandle(ctx, &tap.Info{FullMethodName: pb.BpfrxService_EnterConfigure_FullMethodName})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("primaryInTapHandle on ended idle conn err=%v (code %v), want Unavailable", err, status.Code(err))
	}
}

// TestPrimaryLimitsDefaults19374 pins the shipped production defaults so a leaked
// test override cannot retune production (#19374).
func TestPrimaryLimitsDefaults19374(t *testing.T) {
	if primaryMaxHeaderListSize != 64<<10 {
		t.Fatalf("primaryMaxHeaderListSize = %d, want 65536 (64 KiB)", primaryMaxHeaderListSize)
	}
	if primaryMaxConnsTotal != 128 {
		t.Fatalf("primaryMaxConnsTotal = %d, want 128", primaryMaxConnsTotal)
	}
	if primaryRootReserve != 16 {
		t.Fatalf("primaryRootReserve = %d, want 16", primaryRootReserve)
	}
	if primaryMaxConnsPerUID != 16 {
		t.Fatalf("primaryMaxConnsPerUID = %d, want 16", primaryMaxConnsPerUID)
	}
	if primaryMaxConnsUnattributed != 4 {
		t.Fatalf("primaryMaxConnsUnattributed = %d, want 4", primaryMaxConnsUnattributed)
	}
	if primaryHandshakeHeadroom != 128 {
		t.Fatalf("primaryHandshakeHeadroom = %d, want 128", primaryHandshakeHeadroom)
	}
	if primaryMaxConnectionIdle != 5*time.Minute {
		t.Fatalf("primaryMaxConnectionIdle = %v, want 5m", primaryMaxConnectionIdle)
	}
	if primaryBodyReceiveTimeout != 30*time.Second {
		t.Fatalf("primaryBodyReceiveTimeout = %v, want 30s", primaryBodyReceiveTimeout)
	}
	if primaryConnectionTimeout != 30*time.Second {
		t.Fatalf("primaryConnectionTimeout = %v, want 30s", primaryConnectionTimeout)
	}
	if primaryKeepaliveTime != 2*time.Hour {
		t.Fatalf("primaryKeepaliveTime = %v, want 2h (#20362)", primaryKeepaliveTime)
	}
	if primaryKeepaliveTimeout != 20*time.Second {
		t.Fatalf("primaryKeepaliveTimeout = %v, want 20s", primaryKeepaliveTimeout)
	}
}
