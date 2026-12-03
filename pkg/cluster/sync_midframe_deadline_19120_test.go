package cluster

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #19120: a legitimate frame arriving right as the #16041 absolute epoch
// read deadline expires must get ONE bounded mid-frame completion grace to
// finish reading its remaining bytes (partial header remainder, payload, and
// auth trailer), without advancing nextReadDeadline on semantically rejected
// frames and without defeating bounded slow-loris teardown.

type deadlineRecorderConn19120 struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
	notifyCh  chan time.Time
}

func newDeadlineRecorderConn19120(c net.Conn) *deadlineRecorderConn19120 {
	return &deadlineRecorderConn19120{
		Conn:     c,
		notifyCh: make(chan time.Time, 64),
	}
}

func (c *deadlineRecorderConn19120) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	select {
	case c.notifyCh <- t:
	default:
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineRecorderConn19120) recordedDeadlines() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]time.Time, len(c.deadlines))
	copy(out, c.deadlines)
	return out
}

func (c *deadlineRecorderConn19120) waitNextDeadline(t *testing.T) time.Time {
	t.Helper()
	select {
	case d := <-c.notifyCh:
		return d
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for receiveLoop SetReadDeadline")
		return time.Time{}
	}
}

type authedRecvHarness19120 struct {
	ss     *SessionSync
	ac     *authConn
	rec    *deadlineRecorderConn19120
	peer   *authConn
	cancel context.CancelFunc
	done   chan struct{}
}

func newAuthedRecvHarness19120(t *testing.T, deadline time.Duration, authenticated bool) *authedRecvHarness19120 {
	t.Helper()
	ss := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	ss.readDeadline = deadline
	localRaw, peerRaw := net.Pipe()
	rec := newDeadlineRecorderConn19120(localRaw)
	ac := &authConn{Conn: rec}
	peer := &authConn{Conn: peerRaw}
	if authenticated {
		p2lKey := []byte("19120-peer-to-local-frame-key-32")
		l2pKey := []byte("19120-local-to-peer-frame-key-32")
		ac.readKey = p2lKey
		ac.writeKey = l2pKey
		peer.writeKey = p2lKey
		peer.readKey = l2pKey
	}
	ss.installConn(0, ac)
	ctx, cancel := context.WithCancel(context.Background())
	h := &authedRecvHarness19120{
		ss:     ss,
		ac:     ac,
		rec:    rec,
		peer:   peer,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go func() {
		ss.receiveLoop(ctx, ac)
		close(h.done)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ac.Close()
		_ = peer.Close()
		<-h.done
	})
	return h
}

func buildWireFrame19120(peer *authConn, msgType uint8, payload []byte) []byte {
	raw := encodeRawMessage(msgType, payload)
	if peer != nil && peer.writeAuthed() {
		return peer.sealFrame(raw)
	}
	return raw
}

func readPeerFrame19120(t *testing.T, peer *authConn, timeout time.Duration) (uint8, []byte) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatalf("peer SetReadDeadline: %v", err)
	}
	defer peer.SetReadDeadline(time.Time{}) //nolint:errcheck
	hdr := make([]byte, syncHeaderSize)
	if _, err := io.ReadFull(peer, hdr); err != nil {
		t.Fatalf("read peer reply header: %v", err)
	}
	if [4]byte{hdr[0], hdr[1], hdr[2], hdr[3]} != syncMagic {
		t.Fatalf("peer reply bad magic: %x", hdr[:4])
	}
	msgType := hdr[4]
	length := binary.LittleEndian.Uint32(hdr[8:12])
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(peer, payload); err != nil {
			t.Fatalf("read peer reply payload: %v", err)
		}
	}
	if peer.readAuthed() {
		trailer := make([]byte, syncAuthFrameTrailerSize)
		if _, err := io.ReadFull(peer, trailer); err != nil {
			t.Fatalf("read peer reply auth trailer: %v", err)
		}
		if err := peer.verifyFrame(hdr, payload, trailer); err != nil {
			t.Fatalf("verify peer reply auth trailer: %v", err)
		}
	}
	return msgType, payload
}

func writeAll19120(t *testing.T, c net.Conn, data []byte) {
	t.Helper()
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	defer c.SetWriteDeadline(time.Time{}) //nolint:errcheck
	for len(data) > 0 {
		n, err := c.Write(data)
		if err != nil {
			t.Fatalf("write %d bytes: %v", len(data), err)
		}
		data = data[n:]
	}
}

func sleepUntilOffset19120(target time.Time) {
	if d := time.Until(target); d > 0 {
		time.Sleep(d)
	}
}

func TestSyncMidFrameReadGraceBounds19120(t *testing.T) {
	cases := []struct {
		name         string
		readDeadline time.Duration
		want         time.Duration
	}{
		{"production 10s capped at syncWriteDeadline", syncReadDeadline, syncMidFrameReadGraceMax},
		{"large 1m capped at syncWriteDeadline", time.Minute, syncMidFrameReadGraceMax},
		{"exact 4s hits cap", 4 * time.Second, 2 * time.Second},
		{"short 200ms halved", 200 * time.Millisecond, 100 * time.Millisecond},
		{"short 60ms halved", 60 * time.Millisecond, 30 * time.Millisecond},
		{"non-positive zero falls back to cap", 0, syncMidFrameReadGraceMax},
		{"negative falls back to cap", -time.Second, syncMidFrameReadGraceMax},
		{"tiny 1ns stays positive", time.Nanosecond, time.Nanosecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := syncMidFrameReadGrace(tc.readDeadline); got != tc.want {
				t.Fatalf("syncMidFrameReadGrace(%v) = %v, want %v", tc.readDeadline, got, tc.want)
			}
		})
	}
}

func TestMidFrameReadGraceSurvivesEpochBoundary19120(t *testing.T) {
	const (
		readDeadline = 400 * time.Millisecond // midFrameGrace = 200ms
		leadBefore   = 80 * time.Millisecond
		lagAfter     = 40 * time.Millisecond
	)

	var barrierPayload [8]byte
	binary.LittleEndian.PutUint64(barrierPayload[:], 42)

	t.Run("authed auth trailer arrives past epoch deadline (non-empty payload)", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		splitAt := syncHeaderSize + len(barrierPayload)

		// Deliver header+payload before nextReadDeadline, then deliver the
		// 40-byte auth trailer strictly AFTER nextReadDeadline (within grace).
		sleepUntilOffset19120(epoch.Add(-leadBefore))
		writeAll19120(t, h.peer.Conn, frame[:splitAt])

		sleepUntilOffset19120(epoch.Add(lagAfter))
		writeAll19120(t, h.peer.Conn, frame[splitAt:])

		gotType, gotPayload := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck (%d)", gotType, syncMsgBarrierAck)
		}
		if len(gotPayload) < 8 || binary.LittleEndian.Uint64(gotPayload[:8]) != 42 {
			t.Fatalf("unexpected barrier ack payload: %x", gotPayload)
		}
		select {
		case <-h.done:
			reason, err := h.ac.diag.drop()
			t.Fatalf("receiveLoop tore down live authenticated conn: reason=%q err=%v", reason, err)
		default:
		}
		if !h.ss.IsConnected() {
			t.Fatal("SessionSync disconnected after boundary-straddling auth trailer")
		}
	})

	t.Run("authed auth trailer arrives past epoch deadline (zero-byte payload)", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		// Zero-length payload frame (syncMsgHeartbeat) still carries the 40B
		// auth trailer on an authenticated conn.
		frame := buildWireFrame19120(h.peer, syncMsgHeartbeat, nil)
		splitAt := syncHeaderSize

		sleepUntilOffset19120(epoch.Add(-leadBefore))
		writeAll19120(t, h.peer.Conn, frame[:splitAt])

		sleepUntilOffset19120(epoch.Add(lagAfter))
		writeAll19120(t, h.peer.Conn, frame[splitAt:])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgHeartbeatAck {
			t.Fatalf("reply type = %d, want syncMsgHeartbeatAck (%d)", gotType, syncMsgHeartbeatAck)
		}
		select {
		case <-h.done:
			reason, err := h.ac.diag.drop()
			t.Fatalf("receiveLoop tore down live authenticated conn on zero-payload trailer: reason=%q err=%v", reason, err)
		default:
		}
		if !h.ss.IsConnected() {
			t.Fatal("SessionSync disconnected after zero-payload boundary-straddling auth trailer")
		}
	})

	t.Run("authed payload and trailer arrive past epoch deadline", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		sleepUntilOffset19120(epoch.Add(-leadBefore))
		writeAll19120(t, h.peer.Conn, frame[:syncHeaderSize])

		sleepUntilOffset19120(epoch.Add(lagAfter))
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize:])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck (%d)", gotType, syncMsgBarrierAck)
		}
		if !h.ss.IsConnected() {
			t.Fatal("SessionSync disconnected after boundary-straddling payload")
		}
	})

	t.Run("unauthed payload arrives past epoch deadline", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, false)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		sleepUntilOffset19120(epoch.Add(-leadBefore))
		writeAll19120(t, h.peer.Conn, frame[:syncHeaderSize])

		sleepUntilOffset19120(epoch.Add(lagAfter))
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize:])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck (%d)", gotType, syncMsgBarrierAck)
		}
		if !h.ss.IsConnected() {
			t.Fatal("SessionSync disconnected after unauthed boundary-straddling payload")
		}
	})

	t.Run("partial header straddles epoch deadline", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		const splitAt = 6 // mid-12-byte header

		sleepUntilOffset19120(epoch.Add(-leadBefore))
		writeAll19120(t, h.peer.Conn, frame[:splitAt])

		sleepUntilOffset19120(epoch.Add(lagAfter))
		writeAll19120(t, h.peer.Conn, frame[splitAt:])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck (%d)", gotType, syncMsgBarrierAck)
		}
		if !h.ss.IsConnected() {
			t.Fatal("SessionSync disconnected after partial-header straddle")
		}
	})
}

func TestMidFrameDeadlineArmedOncePerStraddlingFrame19120(t *testing.T) {
	var barrierPayload [8]byte
	binary.LittleEndian.PutUint64(barrierPayload[:], 99)

	t.Run("straddling frame arms one shared grace across payload and trailer", func(t *testing.T) {
		const readDeadline = 400 * time.Millisecond // grace = 200ms
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		sleepUntilOffset19120(epoch.Add(-80 * time.Millisecond))
		writeAll19120(t, h.peer.Conn, frame[:syncHeaderSize])

		// Deliver payload and trailer separately after epoch so both reads
		// observe the mid-frame grace.
		sleepUntilOffset19120(epoch.Add(40 * time.Millisecond))
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize:syncHeaderSize+len(barrierPayload)])
		time.Sleep(15 * time.Millisecond)
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize+len(barrierPayload):])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck", gotType)
		}
		// Wait for the next loop iteration to arm the fresh epoch deadline.
		_ = h.rec.waitNextDeadline(t) // mid-frame grace
		nextEpoch := h.rec.waitNextDeadline(t)
		deadlines := h.rec.recordedDeadlines()
		if len(deadlines) != 3 {
			t.Fatalf("SetReadDeadline count = %d, want 3 (initial epoch, single shared mid-frame grace, next epoch): %v", len(deadlines), deadlines)
		}
		if !deadlines[1].After(epoch) {
			t.Fatalf("mid-frame deadline %v was not after initial epoch %v", deadlines[1], epoch)
		}
		if !nextEpoch.After(deadlines[1]) {
			t.Fatalf("next epoch %v should advance past mid-frame grace %v on accepted frame", nextEpoch, deadlines[1])
		}
	})

	t.Run("partial-header straddle shares one grace across header remainder, payload, and trailer", func(t *testing.T) {
		const readDeadline = 400 * time.Millisecond // grace = 200ms
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		// Write the first 6 header bytes immediately so io.ReadFull(hdrBuf)
		// consumes them well before epoch and blocks until the epoch timeout.
		writeAll19120(t, h.peer.Conn, frame[:6])

		// After the partial-header timeout arms midFrameDeadlineArmed, deliver
		// the remaining 6 header bytes, payload, and auth trailer separately.
		sleepUntilOffset19120(epoch.Add(40 * time.Millisecond))
		writeAll19120(t, h.peer.Conn, frame[6:syncHeaderSize])
		time.Sleep(15 * time.Millisecond)
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize:syncHeaderSize+len(barrierPayload)])
		time.Sleep(15 * time.Millisecond)
		writeAll19120(t, h.peer.Conn, frame[syncHeaderSize+len(barrierPayload):])

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck", gotType)
		}
		_ = h.rec.waitNextDeadline(t) // single shared mid-frame grace from partial-header timeout
		nextEpoch := h.rec.waitNextDeadline(t)
		deadlines := h.rec.recordedDeadlines()
		if len(deadlines) != 3 {
			t.Fatalf("SetReadDeadline count = %d, want 3 (initial epoch, single shared mid-frame grace, next epoch): %v", len(deadlines), deadlines)
		}
		if !deadlines[1].After(epoch) {
			t.Fatalf("mid-frame deadline %v was not after initial epoch %v", deadlines[1], epoch)
		}
		if !nextEpoch.After(deadlines[1]) {
			t.Fatalf("next epoch %v should advance past mid-frame grace %v on accepted frame", nextEpoch, deadlines[1])
		}
	})

	t.Run("non-straddling hot path skips redundant mid-frame SetReadDeadline", func(t *testing.T) {
		const readDeadline = 500 * time.Millisecond // grace = 250ms
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		_ = h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		writeAll19120(t, h.peer.Conn, frame)

		gotType, _ := readPeerFrame19120(t, h.peer, 2*time.Second)
		if gotType != syncMsgBarrierAck {
			t.Fatalf("reply type = %d, want syncMsgBarrierAck", gotType)
		}
		_ = h.rec.waitNextDeadline(t) // next loop epoch
		deadlines := h.rec.recordedDeadlines()
		if len(deadlines) != 2 {
			t.Fatalf("hot-path SetReadDeadline count = %d, want 2 (no extra mid-frame call when well before epoch): %v", len(deadlines), deadlines)
		}
	})
}

func TestMidFrameSlowLorisStillTimesOut19120(t *testing.T) {
	const readDeadline = 200 * time.Millisecond // midFrameGrace = 100ms
	var barrierPayload [8]byte
	binary.LittleEndian.PutUint64(barrierPayload[:], 7)

	assertTimeoutDrop := func(t *testing.T, h *authedRecvHarness19120, wantReason string) {
		t.Helper()
		select {
		case <-h.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("slow-loris peer was not dropped within 2s (want %q)", wantReason)
		}
		reason, err := h.ac.diag.drop()
		if reason != wantReason {
			t.Fatalf("drop reason = %q (err=%v), want %q", reason, err, wantReason)
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("drop err = %v, want net.Error timeout", err)
		}
		if h.ss.IsConnected() {
			t.Fatal("SessionSync remained connected after slow-loris timeout")
		}
	}

	t.Run("stalled auth trailer drops within bounded grace", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		sleepUntilOffset19120(epoch.Add(-50 * time.Millisecond))
		// Send header + payload, withhold the 40-byte auth trailer forever.
		writeAll19120(t, h.peer.Conn, frame[:syncHeaderSize+len(barrierPayload)])

		assertTimeoutDrop(t, h, "receive loop: auth trailer: read error")
	})

	t.Run("stalled payload drops within bounded grace", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		epoch := h.rec.waitNextDeadline(t)

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		sleepUntilOffset19120(epoch.Add(-50 * time.Millisecond))
		// Send only the 12-byte header, withhold payload forever.
		writeAll19120(t, h.peer.Conn, frame[:syncHeaderSize])

		assertTimeoutDrop(t, h, "receive loop: payload: read error")
	})

	t.Run("stalled partial header drops cleanly without desyncing", func(t *testing.T) {
		h := newAuthedRecvHarness19120(t, readDeadline, true)
		_ = h.rec.waitNextDeadline(t)

		// Any heartbeat probe wrongly written after a partial header would
		// surface here instead of EOF/closed.
		var unexpectedBytes atomic.Int32
		drainDone := make(chan struct{})
		go func() {
			defer close(drainDone)
			buf := make([]byte, 64)
			n, _ := h.peer.Conn.Read(buf)
			unexpectedBytes.Add(int32(n))
		}()

		frame := buildWireFrame19120(h.peer, syncMsgBarrier, barrierPayload[:])
		// Write immediately so io.ReadFull(hdrBuf) holds 6 bytes before epoch
		// expires with no race against an idle heartbeat probe.
		writeAll19120(t, h.peer.Conn, frame[:6])

		assertTimeoutDrop(t, h, "receive loop: header: read error")
		<-drainDone
		if got := unexpectedBytes.Load(); got != 0 {
			t.Fatalf("receiveLoop wrote %d bytes (unexpected heartbeat probe) after partial header timeout", got)
		}
	})
}

func TestRejectedStraddlingFramesPreserveEpochDeadline19120(t *testing.T) {
	const readDeadline = 200 * time.Millisecond // midFrameGrace = 100ms

	h := newAuthedRecvHarness19120(t, readDeadline, true)
	h.ss.peerIncarnationState().peerHeartbeatAckEver.Store(true)

	// Drain incoming frames from receiveLoop and count heartbeat probes without
	// answering them (a silent/faulty keyed peer).
	var probes atomic.Int32
	peerReadDone := make(chan struct{})
	go func() {
		defer close(peerReadDone)
		hdr := make([]byte, syncHeaderSize)
		for {
			_ = h.peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(h.peer, hdr); err != nil {
				return
			}
			length := binary.LittleEndian.Uint32(hdr[8:12])
			var payload []byte
			if length > 0 {
				payload = make([]byte, length)
				if _, err := io.ReadFull(h.peer, payload); err != nil {
					return
				}
			}
			trailer := make([]byte, syncAuthFrameTrailerSize)
			if _, err := io.ReadFull(h.peer, trailer); err != nil {
				return
			}
			if err := h.peer.verifyFrame(hdr, payload, trailer); err != nil {
				return
			}
			if hdr[4] == syncMsgHeartbeat {
				probes.Add(1)
			}
		}
	}()

	// Stream valid-HMAC, semantically rejected (unknown type 200) frames that
	// straddle the epoch deadline. Because mid-frame grace MUST NOT advance
	// nextReadDeadline, the next iteration immediately hits the expired
	// nextReadDeadline, counts missedHeartbeats, probes, and tears down on
	// the 2nd miss.
	stopSend := make(chan struct{})
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for {
			select {
			case <-stopSend:
				return
			case <-h.done:
				return
			default:
			}
			frame := buildWireFrame19120(h.peer, 200, []byte{1, 2, 3, 4})
			splitAt := syncHeaderSize + 4
			_ = h.peer.Conn.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := h.peer.Conn.Write(frame[:splitAt]); err != nil {
				return
			}
			select {
			case <-stopSend:
				return
			case <-h.done:
				return
			case <-time.After(35 * time.Millisecond):
			}
			_ = h.peer.Conn.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := h.peer.Conn.Write(frame[splitAt:]); err != nil {
				return
			}
			select {
			case <-stopSend:
				return
			case <-h.done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()

	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		close(stopSend)
		t.Fatal("straddling rejected frames extended nextReadDeadline: no heartbeat teardown within 3s")
	}
	close(stopSend)
	_ = h.peer.Close()
	<-senderDone
	<-peerReadDone

	reason, _ := h.ac.diag.drop()
	if reason != "receive loop: heartbeat ack timeout" {
		t.Fatalf("drop reason = %q, want %q", reason, "receive loop: heartbeat ack timeout")
	}
	if probes.Load() < 1 {
		t.Fatalf("heartbeat probes sent = %d, want >= 1", probes.Load())
	}
	if got := h.ac.diag.framesRead.Load(); got == 0 {
		t.Fatal("expected at least one rejected straddling frame to be read before teardown")
	}
	if h.ss.IsConnected() {
		t.Fatal("SessionSync remained connected after missed-heartbeat teardown")
	}
}

type writeCountConn19120 struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeCountConn19120) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	w.mu.Lock()
	w.writes = append(w.writes, cp)
	w.mu.Unlock()
	return len(p), nil
}

func (w *writeCountConn19120) SetWriteDeadline(time.Time) error { return nil }

func TestWriteFrameLockedAuthenticatedSingleWrite19120(t *testing.T) {
	ss := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	key := []byte("19120-single-write-coalesce-key!")

	t.Run("writeMsg path emits header+payload+trailer in one Write", func(t *testing.T) {
		rec := &writeCountConn19120{}
		ac := &authConn{Conn: rec, writeKey: key, readKey: key}
		payload := []byte("hello-cluster-sync-payload")
		ss.writeMu.Lock()
		err := ss.writeFrameLocked(ac, syncMsgBarrier, payload, nil)
		ss.writeMu.Unlock()
		if err != nil {
			t.Fatalf("writeFrameLocked: %v", err)
		}
		if len(rec.writes) != 1 {
			t.Fatalf("conn.Write calls = %d, want 1 (header+payload+trailer must be coalesced)", len(rec.writes))
		}
		wantLen := syncHeaderSize + len(payload) + syncAuthFrameTrailerSize
		if len(rec.writes[0]) != wantLen {
			t.Fatalf("written bytes = %d, want %d", len(rec.writes[0]), wantLen)
		}
		if err := ac.verifyFrame(rec.writes[0][:syncHeaderSize], rec.writes[0][syncHeaderSize:syncHeaderSize+len(payload)], rec.writes[0][syncHeaderSize+len(payload):]); err != nil {
			t.Fatalf("verifyFrame on single-write bytes: %v", err)
		}
	})

	t.Run("pre-encoded path emits header+payload+trailer in one Write", func(t *testing.T) {
		rec := &writeCountConn19120{}
		ac := &authConn{Conn: rec, writeKey: key, readKey: key}
		payload := []byte("pre-encoded-session-payload")
		encoded := encodeRawMessage(syncMsgBarrier, payload)
		ss.writeMu.Lock()
		err := ss.writeFrameLocked(ac, 0, nil, encoded)
		ss.writeMu.Unlock()
		if err != nil {
			t.Fatalf("writeFrameLocked(encoded): %v", err)
		}
		if len(rec.writes) != 1 {
			t.Fatalf("conn.Write calls = %d, want 1", len(rec.writes))
		}
		wantLen := len(encoded) + syncAuthFrameTrailerSize
		if len(rec.writes[0]) != wantLen {
			t.Fatalf("written bytes = %d, want %d", len(rec.writes[0]), wantLen)
		}
	})
}
