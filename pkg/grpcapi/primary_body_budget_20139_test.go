package grpcapi

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/authz"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc/codes"
)

func dialRawPrimaryH2FromIP20139(t *testing.T, addr, srcIP string) *rawFabricH2Client19221 {
	t.Helper()
	d := net.Dialer{
		Timeout:   2 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)},
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s from %s: %v", addr, srcIP, err)
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		_ = conn.Close()
		t.Fatalf("write client preface: %v", err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		_ = conn.Close()
		t.Fatalf("write client SETTINGS: %v", err)
	}
	c := &rawFabricH2Client19221{
		t:      t,
		conn:   conn,
		framer: fr,
	}
	c.hpackEnc = hpack.NewEncoder(&c.hpackBuf)
	c.hpackDec = hpack.NewDecoder(4096, nil)

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read initial server frame: %v", err)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if err := fr.WriteSettingsAck(); err != nil {
				_ = conn.Close()
				t.Fatalf("write SETTINGS ACK: %v", err)
			}
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return c
}

// TestPrimaryBodyBudgetCapsClassedUIDStalledFlood20139 proves #20139:
//   - An authorized non-root read-only UID stalling partial 16 MiB unary
//     bodies across multiple connections is capped at
//     primaryMaxInFlightBodiesPerUID; excess streams are refused pre-body
//     (before WINDOW_UPDATE or recvAndDecompress) and counted in
//     PrimaryBodyRefusals().
//   - While that UID's per-UID budget is saturated, another non-root UID and
//     root (UID 0) continue executing unary RPCs and large Load requests.
//   - When non-root UIDs saturate the non-root ceiling (total - rootReserve),
//     root (UID 0) still succeeds via the root reserve.
//   - When stalled partial streams disconnect or expire on
//     primaryBodyReceiveTimeout, every slot is released cleanly (0 leaked).
func TestPrimaryBodyBudgetCapsClassedUIDStalledFlood20139(t *testing.T) {
	usePasswdFixture5278(t)

	if primaryMaxInFlightBodiesTotal != 32 ||
		primaryInFlightBodyRootReserve != 8 ||
		primaryMaxInFlightBodiesPerUID != 4 ||
		primaryMaxInFlightBodiesUnattributed != 2 {
		t.Fatalf("unexpected shipped #20139 defaults: total=%d reserve=%d perUID=%d unattr=%d",
			primaryMaxInFlightBodiesTotal, primaryInFlightBodyRootReserve,
			primaryMaxInFlightBodiesPerUID, primaryMaxInFlightBodiesUnattributed)
	}

	origTotal := primaryMaxInFlightBodiesTotal
	origReserve := primaryInFlightBodyRootReserve
	origPerUID := primaryMaxInFlightBodiesPerUID
	origTimeout := primaryBodyReceiveTimeout
	primaryMaxInFlightBodiesTotal = 6
	primaryInFlightBodyRootReserve = 2
	primaryMaxInFlightBodiesPerUID = 2
	primaryBodyReceiveTimeout = 5 * time.Second
	t.Cleanup(func() {
		primaryMaxInFlightBodiesTotal = origTotal
		primaryInFlightBodyRootReserve = origReserve
		primaryMaxInFlightBodiesPerUID = origPerUID
		primaryBodyReceiveTimeout = origTimeout
	})

	// Route peer UID by loopback source IP so one server exercises multiple
	// distinct non-root UIDs + root simultaneously.
	lookupByIP := func(local, _ net.Addr) authz.PeerIdentity {
		tcp, _ := local.(*net.TCPAddr)
		if tcp == nil {
			return authz.PeerIdentity{}
		}
		switch tcp.IP.String() {
		case "127.0.0.2":
			return authz.PeerIdentity{UID: authzUIDReadOnly, OK: true, Local: true}
		case "127.0.0.3":
			return authz.PeerIdentity{UID: authzUIDOperator, OK: true, Local: true}
		case "127.0.0.4":
			return authz.PeerIdentity{UID: 0, OK: true, Local: true}
		default:
			return authz.PeerIdentity{UID: 0, OK: true, Local: true}
		}
	}

	s, addr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: lookupByIP,
	})

	dialFrom := func(srcIP string) *rawFabricH2Client19221 {
		return dialRawPrimaryH2FromIP20139(t, addr, srcIP)
	}

	// UID A (read-only on 127.0.0.2) opens 2 stalled 16 MiB partial bodies across
	// 2 connections — filling its per-UID cap (2).
	a1 := dialFrom("127.0.0.2")
	defer a1.close()
	a1.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := a1.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 256), false); err != nil {
		t.Fatalf("a1 write prefix: %v", err)
	}

	a2 := dialFrom("127.0.0.2")
	defer a2.close()
	a2.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := a2.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 256), false); err != nil {
		t.Fatalf("a2 write prefix: %v", err)
	}

	if !waitUntil19374(2*time.Second, func() bool { return s.PrimaryInFlightBodies() == 2 }) {
		t.Fatalf("PrimaryInFlightBodies = %d, want 2 after 2 stalled partial streams", s.PrimaryInFlightBodies())
	}

	// UID A's 3rd and 4th streams must be rejected pre-body with ResourceExhausted / RST
	// and zero stream WINDOW_UPDATEs.
	a2.openStream(3, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	a2.openStream(5, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	verdicts, err := waitAllVerdicts19374(a2, []uint32{3, 5}, 3*time.Second)
	if err != nil {
		t.Fatalf("waiting for excess stream rejections: %v", err)
	}
	for _, sid := range []uint32{3, 5} {
		v := verdicts[sid]
		if !((v.gotStatus && v.grpcStatus == codes.ResourceExhausted) || v.gotRST) {
			t.Errorf("excess stream %d verdict = %+v, want ResourceExhausted or RST_STREAM", sid, v)
		}
		if v.streamWin != 0 {
			t.Errorf("excess stream %d received stream WINDOW_UPDATE %d bytes (must reject pre-body)", sid, v.streamWin)
		}
	}
	if s.PrimaryBodyRefusals() < 2 {
		t.Errorf("PrimaryBodyRefusals = %d, want >= 2", s.PrimaryBodyRefusals())
	}

	// UID B (operator on 127.0.0.3) saturates the remaining 2 non-root slots
	// (non-root ceiling = total 6 - reserve 2 = 4).
	b1 := dialFrom("127.0.0.3")
	defer b1.close()
	b1.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := b1.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 128), false); err != nil {
		t.Fatalf("b1 stream 1: %v", err)
	}
	b1.openStream(3, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := b1.writeGRPCMessagePrefix(3, maxRecvMsgSize, make([]byte, 128), false); err != nil {
		t.Fatalf("b1 stream 3: %v", err)
	}
	if !waitUntil19374(2*time.Second, func() bool { return s.PrimaryInFlightBodies() == 4 }) {
		t.Fatalf("PrimaryInFlightBodies = %d, want 4", s.PrimaryInFlightBodies())
	}

	// Root (UID 0 on 127.0.0.4) still runs normal RPCs and a legitimate multi-MiB
	// Load request using the root reserve even while all non-root slots are full!
	rootClient := dialPrimary(t, addr)
	if _, err := rootClient.GetStatus(callCtx(t), &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("root GetStatus failed while non-root body budget saturated: %v", err)
	}
	if _, err := rootClient.EnterConfigure(callCtx(t), &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("root EnterConfigure failed: %v", err)
	}
	largeComment := "/* " + strings.Repeat("x", 2<<20) + " */\n" + authzConfig5278
	if _, err := rootClient.Load(callCtx(t), &pb.LoadRequest{
		Mode:    "override",
		Content: largeComment,
	}); err != nil {
		t.Fatalf("root 2 MiB Load failed while non-root body budget saturated: %v", err)
	}

	// Disconnect all stalled clients and verify every body slot is released (0 leaked).
	a1.close()
	a2.close()
	b1.close()
	if !waitUntil19374(3*time.Second, func() bool { return s.PrimaryInFlightBodies() == 0 }) {
		t.Fatalf("PrimaryInFlightBodies = %d after stalled clients closed, want 0 (leaked slots)", s.PrimaryInFlightBodies())
	}

	// Timeout cleanup path: verify primaryBodyReceiveTimeout also releases slots.
	primaryBodyReceiveTimeout = 100 * time.Millisecond
	ts, tAddr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: fixedPeerUID5278(authzUIDReadOnly),
	})
	tc := dialRawFabricH219221(t, tAddr)
	defer tc.close()
	tc.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
	if err := tc.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 128), false); err != nil {
		t.Fatalf("timeout client write prefix: %v", err)
	}
	if _, err := tc.waitVerdict(1, 3*time.Second); err != nil {
		t.Fatalf("timeout client verdict: %v", err)
	}
	if !waitUntil19374(3*time.Second, func() bool { return ts.PrimaryInFlightBodies() == 0 }) {
		t.Fatalf("timeout server PrimaryInFlightBodies = %d after expiry, want 0 (leaked slot)", ts.PrimaryInFlightBodies())
	}

	// Streaming pre-body flood (#20139): stalled partial-body MonitorInterface
	// streams MUST hold their primaryBodyGate slots until first RecvMsg
	// completes, rejecting excess streams pre-body with ResourceExhausted and
	// releasing all slots cleanly on disconnect or timeout.
	primaryBodyReceiveTimeout = 5 * time.Second
	ms, mAddr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: fixedPeerUID5278(authzUIDReadOnly),
	})
	mc := dialRawFabricH219221(t, mAddr)
	defer mc.close()
	mc.openStream(1, pb.BpfrxService_MonitorInterface_FullMethodName, nil, false)
	if err := mc.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 256), false); err != nil {
		t.Fatalf("monitor stream 1 write prefix: %v", err)
	}
	mc.openStream(3, pb.BpfrxService_MonitorInterface_FullMethodName, nil, false)
	if err := mc.writeGRPCMessagePrefix(3, maxRecvMsgSize, make([]byte, 256), false); err != nil {
		t.Fatalf("monitor stream 3 write prefix: %v", err)
	}
	if !waitUntil19374(2*time.Second, func() bool { return ms.PrimaryInFlightBodies() == 2 }) {
		t.Fatalf("monitor server PrimaryInFlightBodies = %d, want 2 while 2 partial-body MonitorInterface streams are stalled", ms.PrimaryInFlightBodies())
	}
	mc.openStream(5, pb.BpfrxService_MonitorInterface_FullMethodName, nil, false)
	mc.openStream(7, pb.BpfrxService_MonitorInterface_FullMethodName, nil, false)
	mVerdicts, err := waitAllVerdicts19374(mc, []uint32{5, 7}, 3*time.Second)
	if err != nil {
		t.Fatalf("waiting for excess MonitorInterface rejections: %v", err)
	}
	for _, sid := range []uint32{5, 7} {
		v := mVerdicts[sid]
		if !((v.gotStatus && v.grpcStatus == codes.ResourceExhausted) || v.gotRST) {
			t.Errorf("excess MonitorInterface stream %d verdict = %+v, want ResourceExhausted or RST_STREAM", sid, v)
		}
		if v.streamWin != 0 {
			t.Errorf("excess MonitorInterface stream %d received stream WINDOW_UPDATE %d bytes (must reject pre-body)", sid, v.streamWin)
		}
	}
	if ms.PrimaryBodyRefusals() < 2 {
		t.Errorf("monitor server PrimaryBodyRefusals = %d, want >= 2", ms.PrimaryBodyRefusals())
	}
	mc.close()
	if !waitUntil19374(3*time.Second, func() bool { return ms.PrimaryInFlightBodies() == 0 }) {
		t.Fatalf("monitor server PrimaryInFlightBodies = %d after disconnect, want 0 (leaked slots)", ms.PrimaryInFlightBodies())
	}

	// Streaming timeout cleanup: a stalled partial-body MonitorInterface stream
	// also expires cleanly on primaryBodyReceiveTimeout with 0 leaked slots.
	primaryBodyReceiveTimeout = 100 * time.Millisecond
	mts, mtAddr := startPrimaryRawTestServer19374(t, Config{
		Store:        authzStore5278(t, authzConfig5278),
		PeerLookupFn: fixedPeerUID5278(authzUIDReadOnly),
	})
	mtc := dialRawFabricH219221(t, mtAddr)
	defer mtc.close()
	mtc.openStream(1, pb.BpfrxService_MonitorInterface_FullMethodName, nil, false)
	if err := mtc.writeGRPCMessagePrefix(1, maxRecvMsgSize, make([]byte, 128), false); err != nil {
		t.Fatalf("monitor timeout write prefix: %v", err)
	}
	if _, err := mtc.waitVerdict(1, 3*time.Second); err != nil {
		t.Fatalf("monitor timeout verdict: %v", err)
	}
	if !waitUntil19374(3*time.Second, func() bool { return mts.PrimaryInFlightBodies() == 0 }) {
		t.Fatalf("monitor timeout server PrimaryInFlightBodies = %d after expiry, want 0", mts.PrimaryInFlightBodies())
	}

	// Normal authorized streaming workload (MonitorInterface) disarms and releases
	// its pre-body slot immediately on first RecvMsg, so >perUID concurrent
	// established streams succeed.
	primaryBodyReceiveTimeout = 5 * time.Second
	monClient := dialPrimary(t, mAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var streams []pb.BpfrxService_MonitorInterfaceClient
	for i := range 3 {
		st, err := monClient.MonitorInterface(ctx, &pb.MonitorInterfaceRequest{})
		if err != nil {
			t.Fatalf("MonitorInterface %d open: %v", i, err)
		}
		if _, err := st.Recv(); err != nil {
			t.Fatalf("MonitorInterface %d first Recv: %v", i, err)
		}
		streams = append(streams, st)
	}
	if !waitUntil19374(2*time.Second, func() bool { return ms.PrimaryInFlightBodies() == 0 }) {
		t.Fatalf("monitor server PrimaryInFlightBodies = %d with 3 established streams, want 0", ms.PrimaryInFlightBodies())
	}
	_ = streams
}
