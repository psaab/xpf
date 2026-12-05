package grpcapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type rawFabricH2Client19221 struct {
	t                   *testing.T
	conn                net.Conn
	framer              *http2.Framer
	hpackBuf            bytes.Buffer
	hpackEnc            *hpack.Encoder
	hpackDec            *hpack.Decoder
	serverMaxStreams    uint32
	hasServerMaxStrms   bool
	serverMaxHeaderList uint32
	hasServerMaxHdrList bool
}

func dialRawFabricH219221(t *testing.T, addr string) *rawFabricH2Client19221 {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		conn.Close()
		t.Fatalf("write client preface: %v", err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		conn.Close()
		t.Fatalf("write client SETTINGS: %v", err)
	}
	c := &rawFabricH2Client19221{
		t:      t,
		conn:   conn,
		framer: fr,
	}
	c.hpackEnc = hpack.NewEncoder(&c.hpackBuf)
	c.hpackDec = hpack.NewDecoder(4096, nil)

	// Read server's initial SETTINGS and ACK it.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotSettings := false
	for !gotSettings {
		f, err := fr.ReadFrame()
		if err != nil {
			conn.Close()
			t.Fatalf("read initial server frame: %v", err)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			_ = sf.ForeachSetting(func(s http2.Setting) error {
				switch s.ID {
				case http2.SettingMaxConcurrentStreams:
					c.serverMaxStreams = s.Val
					c.hasServerMaxStrms = true
				case http2.SettingMaxHeaderListSize:
					c.serverMaxHeaderList = s.Val
					c.hasServerMaxHdrList = true
				}
				return nil
			})
			if err := fr.WriteSettingsAck(); err != nil {
				conn.Close()
				t.Fatalf("write SETTINGS ACK: %v", err)
			}
			gotSettings = true
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return c
}

func (c *rawFabricH2Client19221) close() {
	_ = c.conn.Close()
}

func (c *rawFabricH2Client19221) openStreamFields(streamID uint32, method string, extra []hpack.HeaderField, endStream bool) {
	c.t.Helper()
	c.hpackBuf.Reset()
	fields := make([]hpack.HeaderField, 0, 6+len(extra))
	fields = append(fields,
		hpack.HeaderField{Name: ":method", Value: "POST"},
		hpack.HeaderField{Name: ":scheme", Value: "http"},
		hpack.HeaderField{Name: ":path", Value: method},
		hpack.HeaderField{Name: ":authority", Value: c.conn.RemoteAddr().String()},
		hpack.HeaderField{Name: "content-type", Value: "application/grpc"},
		hpack.HeaderField{Name: "te", Value: "trailers"},
	)
	fields = append(fields, extra...)
	for _, hf := range fields {
		if err := c.hpackEnc.WriteField(hf); err != nil {
			c.t.Fatalf("hpack write %s: %v", hf.Name, err)
		}
	}
	block := append([]byte(nil), c.hpackBuf.Bytes()...)
	const maxChunk = 16384
	firstLen := len(block)
	if firstLen > maxChunk {
		firstLen = maxChunk
	}
	if err := c.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: block[:firstLen],
		EndStream:     endStream,
		EndHeaders:    firstLen == len(block),
	}); err != nil {
		c.t.Fatalf("WriteHeaders stream %d: %v", streamID, err)
	}
	rem := block[firstLen:]
	for len(rem) > 0 {
		n := len(rem)
		if n > maxChunk {
			n = maxChunk
		}
		if err := c.framer.WriteContinuation(streamID, n == len(rem), rem[:n]); err != nil {
			c.t.Fatalf("WriteContinuation stream %d: %v", streamID, err)
		}
		rem = rem[n:]
	}
}

func (c *rawFabricH2Client19221) openStream(streamID uint32, method string, extra map[string]string, endStream bool) {
	c.t.Helper()
	fields := make([]hpack.HeaderField, 0, len(extra))
	for k, v := range extra {
		fields = append(fields, hpack.HeaderField{Name: k, Value: v})
	}
	c.openStreamFields(streamID, method, fields, endStream)
}

func (c *rawFabricH2Client19221) writeGRPCMessagePrefix(streamID uint32, declaredLen uint32, payload []byte, endStream bool) error {
	var hdr [5]byte
	hdr[0] = 0 // uncompressed
	binary.BigEndian.PutUint32(hdr[1:5], declaredLen)
	buf := make([]byte, 0, 5+len(payload))
	buf = append(buf, hdr[:]...)
	buf = append(buf, payload...)

	const maxChunk = 16384
	for len(buf) > 0 {
		n := len(buf)
		if n > maxChunk {
			n = maxChunk
		}
		last := n == len(buf) && endStream
		if err := c.framer.WriteData(streamID, last, buf[:n]); err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

type rawStreamVerdict19221 struct {
	gotStatus   bool
	grpcStatus  codes.Code
	grpcMessage string
	gotRST      bool
	rstCode     http2.ErrCode
	gotGoAway   bool
	goAwayCode  http2.ErrCode
	streamWin   uint64
}

func (c *rawFabricH2Client19221) waitVerdict(streamID uint32, timeout time.Duration) (rawStreamVerdict19221, error) {
	var v rawStreamVerdict19221
	deadline := time.Now().Add(timeout)
	for {
		_ = c.conn.SetReadDeadline(deadline)
		f, err := c.framer.ReadFrame()
		if err != nil {
			return v, err
		}
		switch fr := f.(type) {
		case *http2.WindowUpdateFrame:
			if fr.StreamID == streamID {
				v.streamWin += uint64(fr.Increment)
			}
		case *http2.HeadersFrame:
			if fr.StreamID != streamID {
				continue
			}
			fields, err := c.hpackDec.DecodeFull(fr.HeaderBlockFragment())
			if err != nil {
				return v, err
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
				return v, nil
			}
		case *http2.RSTStreamFrame:
			if fr.StreamID != streamID {
				continue
			}
			v.gotRST = true
			v.rstCode = fr.ErrCode
			return v, nil
		case *http2.GoAwayFrame:
			v.gotGoAway = true
			v.goAwayCode = fr.ErrCode
			return v, nil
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
}

func startFabricTestServer19221(t *testing.T, key string, armed bool) (*Server, string) {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride("system { host-name fw; }"); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s := NewServer("127.0.0.1:0", Config{
		Store:            store,
		FabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
	})
	s.fabricAuthKeyFn = func() []byte {
		if key == "" {
			return nil
		}
		return []byte(key)
	}
	if armed {
		s.fabricPeerAuthSeen.Store(true)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.serveUntilDone(ctx, s.buildFabricServer(), s.fabricBoundListener(lis))
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s, lis.Addr().String()
}

// TestFabricPreAuth16MiBStallRejectedBeforeBuffering19221 is the decisive #19221
// regression: unauthenticated raw HTTP/2 streams declaring a 16 MiB unary gRPC
// frame (or oversized header block) and stalling without END_STREAM must be
// rejected before body/header buffering, without granting a large stream window.
func TestFabricPreAuth16MiBStallRejectedBeforeBuffering19221(t *testing.T) {
	t.Run("armed-tokenless-GetStatus", func(t *testing.T) {
		_, addr := startFabricTestServer19221(t, fabricTestKey, true)
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		const streams = 8
		const declared = 16 << 20 // 16 MiB
		for i := 0; i < streams; i++ {
			sid := uint32(1 + i*2)
			c.openStream(sid, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
			// Declare a 16 MiB frame and stall (do not send END_STREAM).
			_ = c.writeGRPCMessagePrefix(sid, declared, bytes.Repeat([]byte("A"), 4096), false)

			v, err := c.waitVerdict(sid, 2*time.Second)
			if err != nil {
				t.Fatalf("stream %d did not reject pre-body within 2s (likely stalled buffering 16 MiB): %v", sid, err)
			}
			if !v.gotStatus || v.grpcStatus != codes.Unauthenticated {
				t.Fatalf("stream %d verdict = %+v, want grpc-status Unauthenticated", sid, v)
			}
			if v.streamWin != 0 {
				t.Fatalf("stream %d granted stream window %d bytes, want 0 (pre-body rejection)", sid, v.streamWin)
			}
		}
	})

	t.Run("non-allowlisted-Load-rejected-prebody", func(t *testing.T) {
		_, addr := startFabricTestServer19221(t, fabricTestKey, true)
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		// Tokenless Load -> Unauthenticated pre-body.
		c.openStream(1, pb.BpfrxService_Load_FullMethodName, nil, false)
		_ = c.writeGRPCMessagePrefix(1, 16<<20, bytes.Repeat([]byte("B"), 4096), false)
		v, err := c.waitVerdict(1, 2*time.Second)
		if err != nil {
			t.Fatalf("tokenless Load stalled instead of rejecting pre-body: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("tokenless Load verdict = %+v, want Unauthenticated with streamWin=0", v)
		}

		// Syntactically valid 64-hex token on non-allowlisted Load -> PermissionDenied pre-body.
		fakeHex := strings.Repeat("ab", 32)
		c.openStream(3, pb.BpfrxService_Load_FullMethodName, map[string]string{fabricAuthMetadataKey: fakeHex}, false)
		_ = c.writeGRPCMessagePrefix(3, 16<<20, bytes.Repeat([]byte("C"), 4096), false)
		v, err = c.waitVerdict(3, 2*time.Second)
		if err != nil {
			t.Fatalf("hex-token Load stalled instead of rejecting pre-body: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.PermissionDenied || v.streamWin != 0 {
			t.Fatalf("hex-token Load verdict = %+v, want PermissionDenied with streamWin=0", v)
		}
	})

	t.Run("unarmed-grace-GetStatus-16MiB-rejected-by-recv-cap", func(t *testing.T) {
		// Even during the 5-minute unarmed rollout grace where tokenless GetStatus
		// is admitted at InTapHandle, declaring a 16 MiB frame must be rejected
		// immediately with ResourceExhausted before buffering.
		_, addr := startFabricTestServer19221(t, fabricTestKey, false)
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		for i := 0; i < 4; i++ {
			sid := uint32(1 + i*2)
			c.openStream(sid, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
			_ = c.writeGRPCMessagePrefix(sid, 16<<20, bytes.Repeat([]byte("D"), 1024), false)

			v, err := c.waitVerdict(sid, 2*time.Second)
			if err != nil {
				if errors.Is(err, io.EOF) {
					t.Fatalf("stream %d EOF", sid)
				}
				t.Fatalf("unarmed-grace GetStatus stream %d stalled on 16 MiB header instead of rejecting: %v", sid, err)
			}
			if !v.gotStatus || v.grpcStatus != codes.ResourceExhausted {
				t.Fatalf("unarmed-grace GetStatus stream %d verdict = %+v, want ResourceExhausted", sid, v)
			}
			if v.streamWin > uint64(fabricMaxRecvMsgSize) {
				t.Fatalf("unarmed-grace GetStatus stream %d granted stream window %d bytes (> fabricMaxRecvMsgSize %d)", sid, v.streamWin, fabricMaxRecvMsgSize)
			}
		}
	})

	t.Run("expired-rollout-grace-tokenless-GetStatus-rejected-prebody", func(t *testing.T) {
		anchor := time.Date(2026, time.December, 5, 0, 0, 0, 0, time.UTC)
		var now atomic.Int64
		now.Store(anchor.UnixNano())

		s, addr := startFabricTestServer19221(t, fabricTestKey, false)
		s.fabricAuthNowFn = func() time.Time { return time.Unix(0, now.Load()) }
		// Anchor the unarmed grace window at anchor, then advance past expiry.
		_, _ = s.fabricAuthUnarmedGraceRemaining(true, false)
		now.Store(anchor.Add(fabricAuthUnarmedGrace + time.Second).UnixNano())

		c := dialRawFabricH219221(t, addr)
		defer c.close()

		c.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, nil, false)
		_ = c.writeGRPCMessagePrefix(1, 16<<20, bytes.Repeat([]byte("H"), 1024), false)
		v, err := c.waitVerdict(1, 2*time.Second)
		if err != nil {
			t.Fatalf("expired-grace GetStatus stalled: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("expired-grace GetStatus verdict = %+v, want Unauthenticated with streamWin=0", v)
		}
	})

	t.Run("bad-token-GetStatus-and-MonitorInterface-rejected-prebody", func(t *testing.T) {
		_, addr := startFabricTestServer19221(t, fabricTestKey, false)
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		wrongTok := fabricAuthTokenHex([]byte("wrong-key"), time.Now(), pb.BpfrxService_GetStatus_FullMethodName)
		c.openStream(1, pb.BpfrxService_GetStatus_FullMethodName, map[string]string{fabricAuthMetadataKey: wrongTok}, false)
		_ = c.writeGRPCMessagePrefix(1, 16<<20, bytes.Repeat([]byte("E"), 1024), false)
		v, err := c.waitVerdict(1, 2*time.Second)
		if err != nil {
			t.Fatalf("bad-token GetStatus stalled: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("bad-token GetStatus verdict = %+v, want Unauthenticated with streamWin=0", v)
		}

		wrongStreamTok := fabricAuthTokenHex([]byte("wrong-key"), time.Now(), pb.BpfrxService_MonitorInterface_FullMethodName)
		c.openStream(3, pb.BpfrxService_MonitorInterface_FullMethodName, map[string]string{fabricAuthMetadataKey: wrongStreamTok}, false)
		v, err = c.waitVerdict(3, 2*time.Second)
		if err != nil {
			t.Fatalf("bad-token MonitorInterface stalled: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("bad-token MonitorInterface verdict = %+v, want Unauthenticated with streamWin=0", v)
		}

		// Malformed non-hex token on body-bearing GetSessions -> Unauthenticated pre-body.
		c.openStream(5, pb.BpfrxService_GetSessions_FullMethodName, map[string]string{fabricAuthMetadataKey: "not-hex!!"}, false)
		_ = c.writeGRPCMessagePrefix(5, 16<<20, bytes.Repeat([]byte("F"), 1024), false)
		v, err = c.waitVerdict(5, 2*time.Second)
		if err != nil {
			t.Fatalf("malformed-token GetSessions stalled: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("malformed-token GetSessions verdict = %+v, want Unauthenticated with streamWin=0", v)
		}
	})

	t.Run("unkeyed-non-GetStatus-rejected-prebody", func(t *testing.T) {
		_, addr := startFabricTestServer19221(t, "", false)
		c := dialRawFabricH219221(t, addr)
		defer c.close()

		c.openStream(1, pb.BpfrxService_GetSessions_FullMethodName, nil, false)
		_ = c.writeGRPCMessagePrefix(1, 16<<20, bytes.Repeat([]byte("G"), 1024), false)
		v, err := c.waitVerdict(1, 2*time.Second)
		if err != nil {
			t.Fatalf("unkeyed GetSessions stalled: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.Unauthenticated || v.streamWin != 0 {
			t.Fatalf("unkeyed GetSessions verdict = %+v, want Unauthenticated with streamWin=0", v)
		}
	})

	t.Run("oversized-header-list-rejected-prebody", func(t *testing.T) {
		// grpc-go defaults MaxHeaderListSize to 16 MiB. Verify buildFabricServer
		// enforces fabricMaxHeaderListSize (16 KiB) in both shapes:
		// (a) single HEADERS frame whose RFC 7540 header-list size exceeds 16 KiB
		//     -> framer marks MetaHeadersFrame.Truncated and operateHeaders sends
		//        RST_STREAM(FRAME_SIZE_ERROR) with streamWin=0;
		// (b) multi-frame HEADERS + CONTINUATION exceeding 16 KiB
		//     -> framer aborts with ConnectionError(PROTOCOL_ERROR) and closes the
		//        connection immediately without parsing the CONTINUATION block.
		_, addr := startFabricTestServer19221(t, fabricTestKey, true)
		fakeHex := strings.Repeat("ef", 32)

		// (a) Single HEADERS frame exceeding 16 KiB RFC 7540 list size (32-byte
		// per-field overhead pushes 400 x 16-byte fields past 16 KiB in ~8 KiB wire).
		c1 := dialRawFabricH219221(t, addr)
		defer c1.close()
		extraSmall := make([]hpack.HeaderField, 0, 401)
		extraSmall = append(extraSmall, hpack.HeaderField{Name: fabricAuthMetadataKey, Value: fakeHex})
		for i := range 400 {
			extraSmall = append(extraSmall, hpack.HeaderField{
				Name:  fmt.Sprintf("x-h-%03d", i),
				Value: "0123456789",
			})
		}
		c1.openStreamFields(1, pb.BpfrxService_GetSessions_FullMethodName, extraSmall, false)
		v, err := c1.waitVerdict(1, 2*time.Second)
		if err != nil {
			t.Fatalf("oversized single-frame header list failed: %v", err)
		}
		if !v.gotRST || v.rstCode != http2.ErrCodeFrameSize || v.streamWin != 0 {
			t.Fatalf("oversized single-frame header list verdict = %+v, want RST_STREAM(FRAME_SIZE_ERROR) with streamWin=0", v)
		}

		// (b) Multi-frame HEADERS + CONTINUATION > 24 KiB -> immediate connection
		// teardown (GOAWAY or EOF) before allocating or granting any stream window.
		c2 := dialRawFabricH219221(t, addr)
		defer c2.close()
		extraBig := make([]hpack.HeaderField, 0, 25)
		extraBig = append(extraBig, hpack.HeaderField{Name: fabricAuthMetadataKey, Value: fakeHex})
		padVal := strings.Repeat("p", 1024)
		for i := range 24 {
			extraBig = append(extraBig, hpack.HeaderField{
				Name:  fmt.Sprintf("x-pad-%02d", i),
				Value: padVal,
			})
		}
		c2.openStreamFields(1, pb.BpfrxService_GetSessions_FullMethodName, extraBig, false)
		v2, err := c2.waitVerdict(1, 2*time.Second)
		if err == nil {
			if !v2.gotGoAway && !v2.gotRST {
				t.Fatalf("oversized CONTINUATION header list accepted unexpectedly: %+v", v2)
			}
		} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "reset by peer") {
			t.Fatalf("oversized CONTINUATION header list unexpected error (want EOF/reset/GOAWAY): %v", err)
		}
		if v2.streamWin != 0 {
			t.Fatalf("oversized CONTINUATION header list granted streamWin = %d, want 0", v2.streamWin)
		}
	})
}

// TestFabricPreAuthStalledBodyTimesOut19221 verifies that even when a stream
// passes InTapHandle (e.g. a syntactically valid token on a body-bearing method
// or a valid MonitorInterface connection token) and declares a frame within
// fabricMaxRecvMsgSize, stalling 1 byte short without grpc-timeout is aborted
// with DeadlineExceeded by fabricBodyReceiveTimeout.
func TestFabricPreAuthStalledBodyTimesOut19221(t *testing.T) {
	origTimeout := fabricBodyReceiveTimeout
	fabricBodyReceiveTimeout = 150 * time.Millisecond
	t.Cleanup(func() { fabricBodyReceiveTimeout = origTimeout })

	_, addr := startFabricTestServer19221(t, fabricTestKey, true)
	c := dialRawFabricH219221(t, addr)
	defer c.close()

	t.Run("unary-stalled-below-maxrecv", func(t *testing.T) {
		fakeHex := strings.Repeat("cd", 32)
		c.openStream(1, pb.BpfrxService_GetSessions_FullMethodName, map[string]string{fabricAuthMetadataKey: fakeHex}, false)
		// Declare 1024 bytes (< 64 KiB cap) and send 1023 bytes, stalling 1 byte short.
		if err := c.writeGRPCMessagePrefix(1, 1024, bytes.Repeat([]byte("X"), 1023), false); err != nil {
			t.Fatalf("writeGRPCMessagePrefix: %v", err)
		}
		v, err := c.waitVerdict(1, 3*time.Second)
		if err != nil {
			t.Fatalf("stalled unary stream did not time out: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.DeadlineExceeded {
			t.Fatalf("stalled unary stream verdict = %+v, want DeadlineExceeded", v)
		}
	})

	t.Run("stream-MonitorInterface-stalled-first-msg", func(t *testing.T) {
		tok := fabricAuthTokenHex([]byte(fabricTestKey), time.Now(), pb.BpfrxService_MonitorInterface_FullMethodName)
		c.openStream(3, pb.BpfrxService_MonitorInterface_FullMethodName, map[string]string{fabricAuthMetadataKey: tok}, false)
		// Declare 128 bytes and send 127 bytes, stalling 1 byte short on first RecvMsg.
		if err := c.writeGRPCMessagePrefix(3, 128, bytes.Repeat([]byte("Y"), 127), false); err != nil {
			t.Fatalf("writeGRPCMessagePrefix: %v", err)
		}
		v, err := c.waitVerdict(3, 3*time.Second)
		if err != nil {
			t.Fatalf("stalled MonitorInterface stream did not time out: %v", err)
		}
		if !v.gotStatus || v.grpcStatus != codes.DeadlineExceeded {
			t.Fatalf("stalled MonitorInterface verdict = %+v, want DeadlineExceeded", v)
		}
	})
}

// TestFabricAuthenticatedPeerUnaryAndStreamUnaffected19221 verifies that
// legitimate authenticated peer RPCs (unary read, single-use nonce-bearing
// mutation, and long-lived MonitorInterface stream) continue working 100%,
// while an authenticated oversized request exceeding fabricMaxRecvMsgSize is
// rejected cleanly with ResourceExhausted.
func TestFabricAuthenticatedPeerUnaryAndStreamUnaffected19221(t *testing.T) {
	origTimeout := fabricBodyReceiveTimeout
	fabricBodyReceiveTimeout = 150 * time.Millisecond
	t.Cleanup(func() { fabricBodyReceiveTimeout = origTimeout })

	_, addr := startFabricTestServer19221(t, fabricTestKey, true)

	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(NewFabricAuthCreds(func() []byte { return []byte(fabricTestKey) })),
		grpc.WithUnaryInterceptor(FabricAuthUnaryClientInterceptor),
		grpc.WithStreamInterceptor(FabricAuthStreamClientInterceptor),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	client := pb.NewBpfrxServiceClient(conn)

	// 1. Authenticated unary read (GetStatus).
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.GetStatus(ctx, &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("authenticated GetStatus failed: %v", err)
	}

	// 2. Authenticated single-use nonce mutation (ClearSessions) x2: proves
	// InTapHandle does not double-consume the replay cache entry or break nonces.
	// With DP == nil the handler returns codes.Unavailable ("dataplane not loaded")
	// AFTER passing InTapHandle + fabricAuthUnaryInterceptor + replay cache +
	// fabricAllowlistUnaryInterceptor.
	for i := range 2 {
		mctx, mcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := client.ClearSessions(mctx, &pb.ClearSessionsRequest{Protocol: "tcp"})
		mcancel()
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("authenticated ClearSessions #%d got status %v (%v), want Unavailable (handler reached after auth+replay)", i+1, status.Code(err), err)
		}
	}

	// 3. Authenticated request exceeding fabricMaxRecvMsgSize (64 KiB) -> ResourceExhausted.
	oversized := strings.Repeat("z", fabricMaxRecvMsgSize+1024)
	octx, ocancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, err = client.GetSessions(octx, &pb.GetSessionsRequest{Application: oversized})
	ocancel()
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized GetSessions status = %v (%v), want ResourceExhausted", status.Code(err), err)
	}

	// 4. Authenticated MonitorInterface stream must survive well past the
	// shortened 150ms fabricBodyReceiveTimeout once its first request message
	// is delivered, proving disarm works for long-lived streams without deadlocking.
	monReq := &pb.MonitorInterfaceRequest{}
	digest, err := fabricRequestDigest(monReq)
	if err != nil {
		t.Fatalf("fabricRequestDigest: %v", err)
	}
	argsTok := fabricAuthTokenHexForDigest([]byte(fabricTestKey), time.Now(), pb.BpfrxService_MonitorInterface_FullMethodName, digest)
	sctx, scancel := context.WithTimeout(
		metadata.NewOutgoingContext(context.Background(), metadata.Pairs(fabricAuthArgsBoundKey, argsTok)),
		5*time.Second,
	)
	defer scancel()
	stream, err := client.MonitorInterface(sctx, monReq)
	if err != nil {
		t.Fatalf("authenticated MonitorInterface open failed: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("authenticated MonitorInterface first Recv failed: %v", err)
	}
	// Drain frames in a single goroutine until stream terminates; verify the
	// stream stays alive past 2x fabricBodyReceiveTimeout (350ms vs 150ms).
	recvDone := make(chan error, 1)
	go func() {
		for {
			if _, rerr := stream.Recv(); rerr != nil {
				recvDone <- rerr
				return
			}
		}
	}()
	select {
	case rerr := <-recvDone:
		t.Fatalf("authenticated MonitorInterface died before 350ms (>2x body timeout): %v", rerr)
	case <-time.After(350 * time.Millisecond):
		// Stream survived past 2x fabricBodyReceiveTimeout cleanly; now cancel and join.
		scancel()
		<-recvDone
	}
}

// TestFabricUnaryDisarmPreservesSlowHandler19221 is a RED-on-revert test for
// the unary disarmFabricBodyTimeout call in fabricAuthUnaryInterceptor: once
// the body arrives and the interceptor is entered, a slow handler (e.g. 46s
// proxied cluster-failover) must NOT be cancelled when fabricBodyReceiveTimeout
// elapses.
func TestFabricUnaryDisarmPreservesSlowHandler19221(t *testing.T) {
	s := keyedServer(fabricTestKey)
	method := pb.BpfrxService_SystemAction_FullMethodName
	req := &pb.SystemActionRequest{Action: "cluster-failover:1:node1"}
	digest, err := fabricRequestDigest(req)
	if err != nil {
		t.Fatalf("fabricRequestDigest: %v", err)
	}
	tok := fabricAuthTokenHexForDigest([]byte(fabricTestKey), time.Now(), method, digest)
	parentCtx, parentCancel := context.WithCancel(ctxWithToken(tok))
	defer parentCancel()
	bodyCtx := newFabricBodyTimeoutCtx(parentCtx, 50*time.Millisecond)

	handlerRan := false
	_, err = s.fabricAuthUnaryInterceptor(bodyCtx, req, &grpc.UnaryServerInfo{FullMethod: method},
		func(ctx context.Context, _ interface{}) (interface{}, error) {
			handlerRan = true
			time.Sleep(120 * time.Millisecond)
			if cerr := ctx.Err(); cerr != nil {
				return nil, fmt.Errorf("handler context expired after disarm: %w", cerr)
			}
			return "ok", nil
		})
	if err != nil {
		t.Fatalf("slow unary handler failed after disarm: %v", err)
	}
	if !handlerRan {
		t.Fatal("slow unary handler did not run")
	}
}

// TestFabricBodyTimeoutCtxLifecycle19221 exercises parent cancellation,
// pre-disarm timeout propagation (verifying a timed-out mutation does not
// consume its single-use replay nonce or invoke the handler), and concurrent
// disarm/timeout/cancel races under -race.
func TestFabricBodyTimeoutCtxLifecycle19221(t *testing.T) {
	t.Run("parent-cancel-before-timeout", func(t *testing.T) {
		parent, cancel := context.WithCancel(context.Background())
		bodyCtx := newFabricBodyTimeoutCtx(parent, time.Second)
		cancel()
		select {
		case <-bodyCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("bodyCtx did not close on parent cancel")
		}
		if err := bodyCtx.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("bodyCtx.Err() = %v, want context.Canceled", err)
		}
		if err := disarmFabricBodyTimeout(bodyCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("disarmFabricBodyTimeout = %v, want context.Canceled", err)
		}
	})

	t.Run("timeout-before-disarm-aborts-without-consuming-nonce", func(t *testing.T) {
		s := keyedServer(fabricTestKey)
		method := pb.BpfrxService_ClearSessions_FullMethodName
		req := &pb.ClearSessionsRequest{
			Protocol:    "tcp",
			FabricNonce: bytes.Repeat([]byte{0x42}, 32),
		}
		digest, err := fabricRequestDigest(req)
		if err != nil {
			t.Fatalf("fabricRequestDigest: %v", err)
		}
		tok := fabricAuthTokenHexForDigest([]byte(fabricTestKey), time.Now(), method, digest)
		bodyCtx := newFabricBodyTimeoutCtx(ctxWithToken(tok), 25*time.Millisecond)
		select {
		case <-bodyCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("bodyCtx did not expire before disarm")
		}
		if err := bodyCtx.Err(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("bodyCtx.Err() = %v, want context.DeadlineExceeded", err)
		}

		// Calling fabricAuthUnaryInterceptor with an already-expired bodyCtx must
		// return DeadlineExceeded without invoking handler or consuming the nonce.
		probe := &unaryCallProbe{}
		_, err = s.fabricAuthUnaryInterceptor(bodyCtx, req, &grpc.UnaryServerInfo{FullMethod: method}, probe.handler)
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("timed-out ClearSessions status = %v (%v), want DeadlineExceeded", status.Code(err), err)
		}
		if probe.called {
			t.Fatal("timed-out ClearSessions invoked handler")
		}

		// Replaying the EXACT same nonce+token on a fresh context must succeed,
		// proving the timed-out call never consumed the replay-cache entry.
		freshProbe := &unaryCallProbe{}
		if _, err := s.fabricAuthUnaryInterceptor(ctxWithToken(tok), req, &grpc.UnaryServerInfo{FullMethod: method}, freshProbe.handler); err != nil {
			t.Fatalf("fresh ClearSessions after timed-out attempt failed (nonce was wrongly consumed): %v", err)
		}
		if !freshProbe.called {
			t.Fatal("fresh ClearSessions did not invoke handler")
		}
	})

	t.Run("concurrent-disarm-timeout-cancel", func(t *testing.T) {
		for range 64 {
			parent, cancel := context.WithCancel(context.Background())
			bodyCtx := newFabricBodyTimeoutCtx(parent, time.Millisecond)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = disarmFabricBodyTimeout(bodyCtx)
			}()
			go func() {
				defer wg.Done()
				cancel()
			}()
			wg.Wait()
			// Parent is cancelled, so bodyCtx must settle cleanly with Canceled or DeadlineExceeded.
			select {
			case <-bodyCtx.Done():
			case <-time.After(time.Second):
				t.Fatal("bodyCtx did not close after parent cancel")
			}
			err := bodyCtx.Err()
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected final Err() = %v", err)
			}
		}
	})
}

// TestFabricPreAuthDefaults19221 pins the shipped fabric transport bounds and
// verifies buildFabricServer advertises the tightened MaxConcurrentStreams and
// MaxHeaderListSize over HTTP/2 SETTINGS.
func TestFabricPreAuthDefaults19221(t *testing.T) {
	if fabricMaxHeaderListSize != 16<<10 {
		t.Fatalf("fabricMaxHeaderListSize = %d, want %d (16 KiB)", fabricMaxHeaderListSize, 16<<10)
	}
	if fabricMaxRecvMsgSize != 64<<10 {
		t.Fatalf("fabricMaxRecvMsgSize = %d, want %d (64 KiB)", fabricMaxRecvMsgSize, 64<<10)
	}
	if fabricMaxConcurrentStreams != 32 {
		t.Fatalf("fabricMaxConcurrentStreams = %d, want 32", fabricMaxConcurrentStreams)
	}
	if fabricBodyReceiveTimeout != 5*time.Second {
		t.Fatalf("fabricBodyReceiveTimeout = %v, want 5s", fabricBodyReceiveTimeout)
	}

	_, addr := startFabricTestServer19221(t, fabricTestKey, true)
	c := dialRawFabricH219221(t, addr)
	defer c.close()
	if !c.hasServerMaxStrms {
		t.Fatal("fabric server did not advertise SETTINGS_MAX_CONCURRENT_STREAMS")
	}
	if c.serverMaxStreams != uint32(fabricMaxConcurrentStreams) {
		t.Fatalf("fabric SETTINGS_MAX_CONCURRENT_STREAMS = %d, want %d", c.serverMaxStreams, fabricMaxConcurrentStreams)
	}
	if !c.hasServerMaxHdrList {
		t.Fatal("fabric server did not advertise SETTINGS_MAX_HEADER_LIST_SIZE")
	}
	if c.serverMaxHeaderList != uint32(fabricMaxHeaderListSize) {
		t.Fatalf("fabric SETTINGS_MAX_HEADER_LIST_SIZE = %d, want %d", c.serverMaxHeaderList, fabricMaxHeaderListSize)
	}
}
