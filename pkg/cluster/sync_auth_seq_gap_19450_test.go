package cluster

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestVerifyFrameRejectsSequenceGapsAndNonOneStart19450 pins strict contiguous
// sequence enforcement in authConn.verifyFrame (#19450):
//   - first verified frame must carry seq == 1 (seq == 0 and seq > 1 rejected);
//   - subsequent frames must carry recvSeq + 1 (gaps rejected with
//     errSyncFrameSeqGap without advancing recvSeq);
//   - replays (seq <= recvSeq) continue returning errSyncFrameReplay (#16434);
//   - uint64 max boundary cannot wrap or overflow.
//
// RED on revert: verifyFrame only checked `a.recvSeen && seq <= a.recvSeq`, so
// gaps (1 -> 3) and non-1 starts (0 or 2) were silently accepted.
func TestVerifyFrameRejectsSequenceGapsAndNonOneStart19450(t *testing.T) {
	key := []byte("19450-verify-frame-contiguous-key")

	t.Run("gap_1_then_3_rejected_without_corrupting_watermark", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key}

		h1, p1, tr1 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgSessionV4, []byte("f1"))))
		h2, p2, tr2 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgDeleteV4, []byte("f2"))))
		h3, p3, tr3 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgSessionV4, []byte("f3"))))

		if err := recv.verifyFrame(h1, p1, tr1); err != nil {
			t.Fatalf("frame 1 must verify: %v", err)
		}
		if !recv.recvSeen || recv.recvSeq != 1 {
			t.Fatalf("after frame 1: watermark = (seen=%v, seq=%d), want (true, 1)", recv.recvSeen, recv.recvSeq)
		}

		// Feed frame 3 while skipping frame 2: must fail with errSyncFrameSeqGap.
		if err := recv.verifyFrame(h3, p3, tr3); !errors.Is(err, errSyncFrameSeqGap) {
			t.Fatalf("frame 3 after frame 1 (gap): err=%v, want %v", err, errSyncFrameSeqGap)
		}
		if !recv.recvSeen || recv.recvSeq != 1 {
			t.Fatalf("rejected gap corrupted watermark: (seen=%v, seq=%d), want (true, 1)", recv.recvSeen, recv.recvSeq)
		}

		// Positive control: feeding 2 then 3 succeeds cleanly.
		if err := recv.verifyFrame(h2, p2, tr2); err != nil {
			t.Fatalf("frame 2 must verify after rejected gap: %v", err)
		}
		if err := recv.verifyFrame(h3, p3, tr3); err != nil {
			t.Fatalf("frame 3 must verify after frame 2: %v", err)
		}
		if recv.recvSeq != 3 {
			t.Fatalf("final watermark seq = %d, want 3", recv.recvSeq)
		}
	})

	t.Run("first_frame_seq_0_rejected", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key}

		h0, p0, tr0 := splitSealedFrame16434(t, send.sealFrameWithSeq(encodeRawMessage(syncMsgHeartbeat, nil), 0))
		if err := recv.verifyFrame(h0, p0, tr0); !errors.Is(err, errSyncFrameSeqGap) {
			t.Fatalf("first frame with seq 0: err=%v, want %v", err, errSyncFrameSeqGap)
		}
		if recv.recvSeen || recv.recvSeq != 0 {
			t.Fatalf("rejected seq 0 mutated watermark: (seen=%v, seq=%d), want (false, 0)", recv.recvSeen, recv.recvSeq)
		}
	})

	t.Run("first_frame_seq_2_rejected", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key}

		_ = send.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil)) // seq 1 excised
		h2, p2, tr2 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil)))
		if err := recv.verifyFrame(h2, p2, tr2); !errors.Is(err, errSyncFrameSeqGap) {
			t.Fatalf("first frame with seq 2: err=%v, want %v", err, errSyncFrameSeqGap)
		}
		if recv.recvSeen || recv.recvSeq != 0 {
			t.Fatalf("rejected seq 2 mutated watermark: (seen=%v, seq=%d), want (false, 0)", recv.recvSeen, recv.recvSeq)
		}
	})

	t.Run("replay_still_returns_errSyncFrameReplay", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key}

		h1, p1, tr1 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgSessionV4, []byte("r1"))))
		h2, p2, tr2 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgSessionV4, []byte("r2"))))

		if err := recv.verifyFrame(h1, p1, tr1); err != nil {
			t.Fatalf("frame 1: %v", err)
		}
		if err := recv.verifyFrame(h2, p2, tr2); err != nil {
			t.Fatalf("frame 2: %v", err)
		}
		if err := recv.verifyFrame(h1, p1, tr1); !errors.Is(err, errSyncFrameReplay) {
			t.Fatalf("older replay: err=%v, want %v", err, errSyncFrameReplay)
		}
		if err := recv.verifyFrame(h2, p2, tr2); !errors.Is(err, errSyncFrameReplay) {
			t.Fatalf("exact replay: err=%v, want %v", err, errSyncFrameReplay)
		}
		if recv.recvSeq != 2 {
			t.Fatalf("watermark moved on replay: seq=%d, want 2", recv.recvSeq)
		}
	})

	t.Run("uint64_max_boundary_safe", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key, recvSeen: true, recvSeq: math.MaxUint64 - 1}

		hMax, pMax, trMax := splitSealedFrame16434(t, send.sealFrameWithSeq(encodeRawMessage(syncMsgHeartbeat, nil), math.MaxUint64))
		if err := recv.verifyFrame(hMax, pMax, trMax); err != nil {
			t.Fatalf("seq MaxUint64 after MaxUint64-1 must verify: %v", err)
		}
		if recv.recvSeq != math.MaxUint64 {
			t.Fatalf("watermark = %d, want MaxUint64", recv.recvSeq)
		}

		// Wraparound to 0 must be rejected without overflowing or advancing.
		hZero, pZero, trZero := splitSealedFrame16434(t, send.sealFrameWithSeq(encodeRawMessage(syncMsgHeartbeat, nil), 0))
		if err := recv.verifyFrame(hZero, pZero, trZero); !errors.Is(err, errSyncFrameReplay) {
			t.Fatalf("wraparound seq 0 after MaxUint64: err=%v, want %v", err, errSyncFrameReplay)
		}
		if err := recv.verifyFrame(hMax, pMax, trMax); !errors.Is(err, errSyncFrameReplay) {
			t.Fatalf("exact replay at MaxUint64: err=%v, want %v", err, errSyncFrameReplay)
		}
		if recv.recvSeq != math.MaxUint64 {
			t.Fatalf("watermark mutated at MaxUint64: got %d", recv.recvSeq)
		}
	})

	t.Run("bad_hmac_precedes_sequence_gap_checks", func(t *testing.T) {
		send := &authConn{writeKey: key}
		recv := &authConn{readKey: key}

		for _, seq := range []uint64{0, 99} {
			h, p, tr := splitSealedFrame16434(t, send.sealFrameWithSeq(encodeRawMessage(syncMsgHeartbeat, nil), seq))
			bad := append([]byte(nil), tr...)
			bad[len(bad)-1] ^= 0xFF
			if err := recv.verifyFrame(h, p, bad); !errors.Is(err, errSyncFrameAuth) {
				t.Fatalf("forged HMAC with seq %d: err=%v, want %v", seq, err, errSyncFrameAuth)
			}
			if recv.recvSeen || recv.recvSeq != 0 {
				t.Fatalf("forged HMAC mutated watermark: (seen=%v, seq=%d), want (false, 0)", recv.recvSeen, recv.recvSeq)
			}
		}

		// After accepting frame 1, a forged HMAC on a gap seq must still return
		// errSyncFrameAuth without mutating recvSeq.
		h1, p1, tr1 := splitSealedFrame16434(t, send.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil)))
		if err := recv.verifyFrame(h1, p1, tr1); err != nil {
			t.Fatalf("frame 1: %v", err)
		}
		h99, p99, tr99 := splitSealedFrame16434(t, send.sealFrameWithSeq(encodeRawMessage(syncMsgHeartbeat, nil), 99))
		bad99 := append([]byte(nil), tr99...)
		bad99[len(bad99)-1] ^= 0x01
		if err := recv.verifyFrame(h99, p99, bad99); !errors.Is(err, errSyncFrameAuth) {
			t.Fatalf("forged HMAC on post-1 gap seq 99: err=%v, want %v", err, errSyncFrameAuth)
		}
		if !recv.recvSeen || recv.recvSeq != 1 {
			t.Fatalf("forged HMAC mutated watermark after frame 1: (seen=%v, seq=%d), want (true, 1)", recv.recvSeen, recv.recvSeq)
		}
	})
}

// TestReceiveLoopDropsConnectionOnSequenceGap19450 verifies end-to-end that
// receiveLoop drops an authenticated connection, counts the error, and never
// dispatches the post-gap frame when an active on-path relay excises a frame
// (1 -> 3) or drops the first frame (starts at 2).
//
// RED on revert: receiveLoop accepts frame 3 (or initial frame 2), keeps the
// connection alive, and dispatches the frame without incrementing Errors.
func TestReceiveLoopDropsConnectionOnSequenceGap19450(t *testing.T) {
	runCase := func(t *testing.T, dropFirst bool) {
		t.Helper()
		localConn, peerConn := tcpPair(t)
		keyI2R := []byte("19450-recvloop-i2r-frame-key-32b")
		keyR2I := []byte("19450-recvloop-r2i-frame-key-32b")

		ss := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		ac := &authConn{Conn: localConn, readKey: keyI2R, writeKey: keyR2I}
		peerAC := &authConn{Conn: peerConn, readKey: keyR2I, writeKey: keyI2R}

		ss.mu.Lock()
		ss.conn0 = ac
		ss.stats.Connected.Store(true)
		ss.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			ss.receiveLoop(ctx, ac)
		}()
		t.Cleanup(func() {
			cancel()
			_ = ac.Close()
			_ = peerConn.Close()
			<-done
		})

		f1 := peerAC.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil))
		f2 := peerAC.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil))
		f3 := peerAC.sealFrame(encodeRawMessage(syncMsgHeartbeat, nil))

		writeRaw := func(data []byte) {
			t.Helper()
			if err := peerConn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("SetWriteDeadline: %v", err)
			}
			defer peerConn.SetWriteDeadline(time.Time{})
			for len(data) > 0 {
				n, err := peerConn.Write(data)
				if err != nil {
					t.Fatalf("write raw frame: %v", err)
				}
				data = data[n:]
			}
		}

		if dropFirst {
			// Skip frame 1; send frame 2 as the first frame on the wire.
			writeRaw(f2)
		} else {
			// Deliver frame 1 and wait for the receiver's HeartbeatAck so we
			// know frame 1 verified and advanced recvSeq to 1.
			writeRaw(f1)
			typ, _ := readPeerFrame19120(t, peerAC, 2*time.Second)
			if typ != syncMsgHeartbeatAck {
				t.Fatalf("expected HeartbeatAck for frame 1, got %d", typ)
			}
			// Excise frame 2 and forward frame 3.
			writeRaw(f3)
		}

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("receiveLoop did not drop the connection on a sequence gap")
		}

		if ss.IsConnected() {
			t.Fatal("SessionSync remained connected after sequence gap")
		}
		if got := ss.Stats().Errors; got == 0 {
			t.Fatal("expected Errors counter > 0 after sequence gap")
		}
		reason, dropErr := ac.diag.drop()
		if reason != "receive loop: frame authentication failed" {
			t.Fatalf("drop reason = %q, want %q", reason, "receive loop: frame authentication failed")
		}
		if !errors.Is(dropErr, errSyncFrameSeqGap) {
			t.Fatalf("drop err = %v, want %v", dropErr, errSyncFrameSeqGap)
		}
		if dropFirst {
			if ac.recvSeen || ac.recvSeq != 0 {
				t.Fatalf("watermark after rejected first frame: (seen=%v, seq=%d), want (false, 0)", ac.recvSeen, ac.recvSeq)
			}
			if got := ac.diag.framesRead.Load(); got != 0 {
				t.Fatalf("framesRead = %d, want 0 (post-gap frame must never reach handleFrame)", got)
			}
		} else {
			if !ac.recvSeen || ac.recvSeq != 1 {
				t.Fatalf("watermark after rejected gap 1->3: (seen=%v, seq=%d), want (true, 1)", ac.recvSeen, ac.recvSeq)
			}
			if got := ac.diag.framesRead.Load(); got != 1 {
				t.Fatalf("framesRead = %d, want 1 (frame 3 must never reach handleFrame)", got)
			}
		}
	}

	t.Run("excised_middle_frame_1_then_3", func(t *testing.T) {
		runCase(t, false)
	})
	t.Run("dropped_first_frame_starts_at_2", func(t *testing.T) {
		runCase(t, true)
	})
}

// TestInPlaceUpgradeAndRotationSequenceContinuity19450 verifies that strict
// contiguous sequence checking is 100% compatible with #6628 in-place auth
// upgrades (unauthenticated -> authenticated starting cleanly at seq == 1) and
// authenticated -> authenticated key rotations (continuing contiguously at
// recvSeq + 1 across key switches with zero spurious drops).
func TestInPlaceUpgradeAndRotationSequenceContinuity19450(t *testing.T) {
	const psk1 = "19450-upgrade-psk-one"
	const psk2 = "19450-upgrade-psk-two"

	t.Run("initial_upgrade_and_rotation_contiguous_sequences", func(t *testing.T) {
		a := newUpgEnd(t, psk1, 0)
		b := newUpgEnd(t, psk1, 1)

		assertFrameSequence(t, runUpgrade(t, a, b), upgradeFrameSequence)
		if !a.ac.authed() || !b.ac.authed() {
			t.Fatal("initial upgrade must authenticate both ends")
		}
		if a.ac.sendSeq.Load() != 0 || b.ac.sendSeq.Load() != 0 {
			t.Fatalf("post-upgrade sendSeq must start at 0 before first sealed frame (a=%d b=%d)",
				a.ac.sendSeq.Load(), b.ac.sendSeq.Load())
		}
		if a.ac.recvSeen || b.ac.recvSeen || a.ac.recvSeq != 0 || b.ac.recvSeq != 0 {
			t.Fatalf("post-upgrade recv watermark must be zero before first sealed frame")
		}

		sendAndVerify := func(from, to *upgEnd, wantSeq uint64, label string) {
			t.Helper()
			from.s.writeMu.Lock()
			err := from.s.writeFrameLocked(from.ac, syncMsgHeartbeat, nil, nil)
			from.s.writeMu.Unlock()
			if err != nil {
				t.Fatalf("%s writeFrameLocked: %v", label, err)
			}
			hdr, body, trailer := readUpgradeFrameRaw(t, from, true)
			if got := binary.LittleEndian.Uint64(trailer[:8]); got != wantSeq {
				t.Fatalf("%s wire seq = %d, want %d", label, got, wantSeq)
			}
			if err := to.ac.verifyFrame(hdr, body, trailer); err != nil {
				t.Fatalf("%s verifyFrame: %v", label, err)
			}
			if to.ac.recvSeq != wantSeq {
				t.Fatalf("%s recvSeq = %d, want %d", label, to.ac.recvSeq, wantSeq)
			}
		}

		// First sealed frames after initial upgrade start cleanly at seq == 1.
		sendAndVerify(a, b, 1, "post-upgrade a->b #1")
		sendAndVerify(a, b, 2, "post-upgrade a->b #2")
		sendAndVerify(b, a, 1, "post-upgrade b->a #1")

		oldAWrite := append([]byte(nil), a.ac.writeKey...)
		oldBWrite := append([]byte(nil), b.ac.writeKey...)

		// Rotate PSK on both ends. pump verifies every sealed rotation frame
		// through to.ac.verifyFrame, proving contiguous sequence continuity:
		// Hello a->b (seq 3), Proof b->a (seq 2), Confirm a->b (seq 4).
		a.s.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 0, cluster: upgClusterID})
		b.s.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 1, cluster: upgClusterID})
		assertFrameSequence(t, runUpgrade(t, a, b), upgradeFrameSequence)

		if bytes.Equal(a.ac.writeKey, oldAWrite) || bytes.Equal(b.ac.writeKey, oldBWrite) {
			t.Fatal("rotation must install new directional frame keys")
		}
		if a.ac.sendSeq.Load() != 4 || b.ac.recvSeq != 4 {
			t.Fatalf("after rotation a->b seq = (send=%d, recv=%d), want (4, 4)", a.ac.sendSeq.Load(), b.ac.recvSeq)
		}
		if b.ac.sendSeq.Load() != 2 || a.ac.recvSeq != 2 {
			t.Fatalf("after rotation b->a seq = (send=%d, recv=%d), want (2, 2)", b.ac.sendSeq.Load(), a.ac.recvSeq)
		}

		// Post-rotation traffic continues contiguously under the new keys.
		sendAndVerify(a, b, 5, "post-rotation a->b #5")
		sendAndVerify(b, a, 3, "post-rotation b->a #3")
	})

	t.Run("live_receiveLoop_survives_initial_upgrade_and_key_rotation", func(t *testing.T) {
		connA, connB := tcpPair(t)
		sA := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		sB := NewSessionSync(":0", "10.0.0.1:4785", &mockSweepDP{})
		acA := &authConn{Conn: connA}
		acB := &authConn{Conn: connB}

		sA.mu.Lock()
		sA.conn0 = acA
		sA.stats.Connected.Store(true)
		sA.mu.Unlock()
		sB.mu.Lock()
		sB.conn0 = acB
		sB.stats.Connected.Store(true)
		sB.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		doneA, doneB := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(doneA)
			sA.receiveLoop(ctx, acA)
		}()
		go func() {
			defer close(doneB)
			sB.receiveLoop(ctx, acB)
		}()
		t.Cleanup(func() {
			cancel()
			_ = acA.Close()
			_ = acB.Close()
			<-doneA
			<-doneB
		})

		waitFor := func(desc string, cond func() bool) {
			t.Helper()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if cond() {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %s", desc)
		}

		// Commit PSK1 on both nodes and upgrade the live stream in place.
		sA.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk1), node: 0, cluster: upgClusterID})
		sB.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk1), node: 1, cluster: upgClusterID})
		sA.ReconcileConnectionAuth("initial-key")

		waitFor("initial in-place upgrade", func() bool {
			sA.writeMu.Lock()
			okA := acA.authed() && bytes.Equal(acA.authPSK, []byte(psk1))
			sA.writeMu.Unlock()
			sB.writeMu.Lock()
			okB := acB.authed() && bytes.Equal(acB.authPSK, []byte(psk1))
			sB.writeMu.Unlock()
			return okA && okB
		})

		// Exchange live authenticated heartbeats in both directions.
		beforeA := acA.diag.framesRead.Load()
		beforeB := acB.diag.framesRead.Load()
		for range 3 {
			sA.SendLivenessKeepalive()
			sB.SendLivenessKeepalive()
		}
		waitFor("post-upgrade heartbeats and acks", func() bool {
			return acA.diag.framesRead.Load() >= beforeA+6 && acB.diag.framesRead.Load() >= beforeB+6
		})

		// Rotate to PSK2 on both nodes and rekey the live authenticated stream.
		sA.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 0, cluster: upgClusterID})
		sB.SetAuthProvider(&fakeSyncAuthProvider{key: []byte(psk2), node: 1, cluster: upgClusterID})
		sA.ReconcileConnectionAuth("rotate-key")

		waitFor("in-place key rotation", func() bool {
			sA.writeMu.Lock()
			okA := acA.authed() && bytes.Equal(acA.authPSK, []byte(psk2))
			sA.writeMu.Unlock()
			sB.writeMu.Lock()
			okB := acB.authed() && bytes.Equal(acB.authPSK, []byte(psk2))
			sB.writeMu.Unlock()
			return okA && okB
		})

		// Exchange more heartbeats under PSK2.
		afterRotA := acA.diag.framesRead.Load()
		afterRotB := acB.diag.framesRead.Load()
		for range 3 {
			sA.SendLivenessKeepalive()
			sB.SendLivenessKeepalive()
		}
		waitFor("post-rotation heartbeats and acks", func() bool {
			return acA.diag.framesRead.Load() >= afterRotA+6 && acB.diag.framesRead.Load() >= afterRotB+6
		})

		if !sA.IsConnected() || !sB.IsConnected() {
			t.Fatalf("live connections dropped across upgrade/rotation (a=%v b=%v)", sA.IsConnected(), sB.IsConnected())
		}
		if sA.Stats().Errors != 0 || sB.Stats().Errors != 0 {
			t.Fatalf("unexpected sync errors across upgrade/rotation (a=%d b=%d)", sA.Stats().Errors, sB.Stats().Errors)
		}
	})
}

type faultWriteStep19450 struct {
	n   int
	err error
}

type faultInjectConn19450 struct {
	net.Conn
	mu               sync.Mutex
	failNextDeadline error
	steps            []faultWriteStep19450
	writes           [][]byte
	closed           atomic.Bool
}

func (c *faultInjectConn19450) SetWriteDeadline(time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failNextDeadline != nil {
		err := c.failNextDeadline
		c.failNextDeadline = nil
		return err
	}
	return nil
}

func (c *faultInjectConn19450) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(c.steps) > 0 {
		step := c.steps[0]
		c.steps = c.steps[1:]
		n := step.n
		if n > len(p) {
			n = len(p)
		}
		if n > 0 {
			c.writes = append(c.writes, append([]byte(nil), p[:n]...))
		}
		return n, step.err
	}
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (c *faultInjectConn19450) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

// TestWriteFullErrorDoesNotAdvanceSendSeqOnOpenConn19450 pins the write-error
// safety contract for strict sequence continuity (#19450):
//   - a zero-byte write failure, SetWriteDeadline error, or initial (0, nil)
//     short write must NOT advance sendSeq or latch writeDesynced, so callers
//     that intentionally leave the connection open never emit a spurious
//     sequence gap on the next frame;
//   - a single-call or multi-chunk partial write (or mid-frame (0, nil) short
//     write) commits sendSeq and latches writeDesynced so every subsequent
//     write immediately fails with net.ErrClosed without writing bytes, while
//     leaving socket close to disconnectConn / disconnectIfWriteDesynced;
//   - sendSeq == math.MaxUint64 latches writeDesynced and fails closed with
//     errSyncFrameSeqExhausted without wrapping to 0.
func TestWriteFullErrorDoesNotAdvanceSendSeqOnOpenConn19450(t *testing.T) {
	key := []byte("19450-write-error-safety-key-32b")
	ss := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})

	t.Run("zero_byte_write_error_keeps_sendSeq_contiguous", func(t *testing.T) {
		fc := &faultInjectConn19450{}
		sendAC := &authConn{Conn: fc, writeKey: key}
		recvAC := &authConn{readKey: key}

		ss.writeMu.Lock()
		if err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil); err != nil {
			ss.writeMu.Unlock()
			t.Fatalf("frame 1 write failed: %v", err)
		}
		fc.mu.Lock()
		fc.steps = []faultWriteStep19450{{n: 0, err: errors.New("transient zero-byte write failure")}}
		fc.mu.Unlock()

		// Simulate a caller that logs and leaves the connection open.
		if err := ss.writeFrameLocked(sendAC, syncMsgPeerCapabilities, []byte{1, 2, 3}, nil); err == nil {
			ss.writeMu.Unlock()
			t.Fatal("expected injected zero-byte write error")
		}
		if got := sendAC.sendSeq.Load(); got != 1 {
			ss.writeMu.Unlock()
			t.Fatalf("zero-byte write error advanced sendSeq to %d, want 1", got)
		}
		if sendAC.writeDesynced.Load() {
			ss.writeMu.Unlock()
			t.Fatal("zero-byte write error must not latch writeDesynced")
		}
		if fc.closed.Load() {
			ss.writeMu.Unlock()
			t.Fatal("zero-byte write error must not close the conn")
		}

		// Next write must emit seq == 2 (no gap).
		if err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil); err != nil {
			ss.writeMu.Unlock()
			t.Fatalf("frame 2 write failed: %v", err)
		}
		ss.writeMu.Unlock()

		if len(fc.writes) != 2 {
			t.Fatalf("recorded wire frames = %d, want 2", len(fc.writes))
		}
		for i, raw := range fc.writes {
			h, p, tr := splitSealedFrame16434(t, raw)
			if err := recvAC.verifyFrame(h, p, tr); err != nil {
				t.Fatalf("recorded frame %d failed verifyFrame: %v", i+1, err)
			}
		}
		if recvAC.recvSeq != 2 {
			t.Fatalf("receiver watermark = %d, want 2", recvAC.recvSeq)
		}
	})

	t.Run("set_write_deadline_error_keeps_sendSeq_contiguous", func(t *testing.T) {
		fc := &faultInjectConn19450{failNextDeadline: errors.New("deadline failed")}
		sendAC := &authConn{Conn: fc, writeKey: key}
		recvAC := &authConn{readKey: key}

		ss.writeMu.Lock()
		if err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil); err == nil {
			ss.writeMu.Unlock()
			t.Fatal("expected SetWriteDeadline error")
		}
		if got := sendAC.sendSeq.Load(); got != 0 {
			ss.writeMu.Unlock()
			t.Fatalf("SetWriteDeadline error advanced sendSeq to %d, want 0", got)
		}
		if sendAC.writeDesynced.Load() {
			ss.writeMu.Unlock()
			t.Fatal("SetWriteDeadline error must not latch writeDesynced")
		}
		if err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil); err != nil {
			ss.writeMu.Unlock()
			t.Fatalf("retry after deadline error failed: %v", err)
		}
		ss.writeMu.Unlock()

		h, p, tr := splitSealedFrame16434(t, fc.writes[0])
		if err := recvAC.verifyFrame(h, p, tr); err != nil {
			t.Fatalf("first wire frame after deadline error failed verifyFrame: %v", err)
		}
		if recvAC.recvSeq != 1 {
			t.Fatalf("receiver watermark = %d, want 1", recvAC.recvSeq)
		}
	})

	t.Run("partial_write_latches_writeDesynced_and_disconnectIfWriteDesynced_closes", func(t *testing.T) {
		fc := &faultInjectConn19450{
			steps: []faultWriteStep19450{{n: 8, err: io.ErrShortWrite}},
		}
		localSS := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		sendAC := &authConn{Conn: fc, writeKey: key}
		localSS.mu.Lock()
		localSS.conn0 = sendAC
		localSS.stats.Connected.Store(true)
		localSS.mu.Unlock()

		localSS.writeMu.Lock()
		err := localSS.writeFrameLocked(sendAC, syncMsgAuthUpgradeConfirm, []byte("confirm"), nil)
		localSS.writeMu.Unlock()
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("partial write err = %v, want %v", err, io.ErrShortWrite)
		}
		if !sendAC.writeDesynced.Load() {
			t.Fatal("partial write error must latch writeDesynced")
		}
		if got := sendAC.sendSeq.Load(); got != 1 {
			t.Fatalf("partial write sendSeq = %d, want 1", got)
		}
		// writeFull must NOT close the socket directly (preserving #18521 noteDrop
		// and peerClosed drain); subsequent writes are already blocked by writeDesynced.
		if fc.closed.Load() {
			t.Fatal("writeFull must not close conn before caller calls disconnectConn")
		}
		localSS.writeMu.Lock()
		err2 := localSS.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil)
		localSS.writeMu.Unlock()
		if !errors.Is(err2, net.ErrClosed) {
			t.Fatalf("subsequent write after writeDesynced = %v, want %v", err2, net.ErrClosed)
		}
		if len(fc.writes) != 1 {
			t.Fatalf("subsequent write emitted bytes onto desynced stream: writes=%d, want 1", len(fc.writes))
		}
		if got := sendAC.sendSeq.Load(); got != 1 {
			t.Fatalf("blocked write mutated sendSeq: got %d, want 1", got)
		}

		// Advisory caller teardown helper stamps noteDrop and closes cleanly.
		localSS.disconnectIfWriteDesynced(sendAC, "auth upgrade confirm write failed", err)
		if !fc.closed.Load() {
			t.Fatal("disconnectIfWriteDesynced must close desynchronized conn")
		}
		reason, dropErr := sendAC.diag.drop()
		if reason != "auth upgrade confirm write failed" || !errors.Is(dropErr, io.ErrShortWrite) {
			t.Fatalf("noteDrop = (%q, %v), want (%q, %v)", reason, dropErr, "auth upgrade confirm write failed", io.ErrShortWrite)
		}
	})

	t.Run("multi_chunk_partial_write_commits_sendSeq_and_latches_writeDesynced", func(t *testing.T) {
		fc := &faultInjectConn19450{
			steps: []faultWriteStep19450{
				{n: 8, err: nil},
				{n: 0, err: os.ErrDeadlineExceeded},
			},
		}
		sendAC := &authConn{Conn: fc, writeKey: key}

		ss.writeMu.Lock()
		err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("multi-chunk partial write err = %v, want %v", err, os.ErrDeadlineExceeded)
		}
		if got := sendAC.sendSeq.Load(); got != 1 {
			t.Fatalf("multi-chunk partial write sendSeq = %d, want 1", got)
		}
		if !sendAC.writeDesynced.Load() {
			t.Fatal("multi-chunk partial write must latch writeDesynced")
		}
		ss.writeMu.Lock()
		err2 := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err2, net.ErrClosed) {
			t.Fatalf("write after multi-chunk desync = %v, want %v", err2, net.ErrClosed)
		}
		if len(fc.writes) != 1 || len(fc.writes[0]) != 8 {
			t.Fatalf("expected only the 8-byte first chunk on wire, got %d writes", len(fc.writes))
		}
	})

	t.Run("zero_nil_short_write_guard", func(t *testing.T) {
		// Case 1: (0, nil) on the first call (wrote == 0) must not advance
		// sendSeq or latch writeDesynced.
		fc0 := &faultInjectConn19450{
			steps: []faultWriteStep19450{{n: 0, err: nil}},
		}
		ac0 := &authConn{Conn: fc0, writeKey: key}
		ss.writeMu.Lock()
		err := ss.writeFrameLocked(ac0, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("(0, nil) at wrote==0: err=%v, want %v", err, io.ErrShortWrite)
		}
		if ac0.sendSeq.Load() != 0 || ac0.writeDesynced.Load() {
			t.Fatalf("(0, nil) at wrote==0 mutated state: sendSeq=%d writeDesynced=%v",
				ac0.sendSeq.Load(), ac0.writeDesynced.Load())
		}

		// Case 2: (0, nil) after partial chunk (wrote > 0) must commit sendSeq
		// and latch writeDesynced.
		fc1 := &faultInjectConn19450{
			steps: []faultWriteStep19450{
				{n: 8, err: nil},
				{n: 0, err: nil},
			},
		}
		ac1 := &authConn{Conn: fc1, writeKey: key}
		ss.writeMu.Lock()
		err = ss.writeFrameLocked(ac1, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("(0, nil) at wrote>0: err=%v, want %v", err, io.ErrShortWrite)
		}
		if ac1.sendSeq.Load() != 1 || !ac1.writeDesynced.Load() {
			t.Fatalf("(0, nil) at wrote>0 state = (sendSeq=%d, writeDesynced=%v), want (1, true)",
				ac1.sendSeq.Load(), ac1.writeDesynced.Load())
		}
	})

	t.Run("sendSeq_exhaustion_fails_closed", func(t *testing.T) {
		fc := &faultInjectConn19450{}
		sendAC := &authConn{Conn: fc, writeKey: key}
		sendAC.sendSeq.Store(math.MaxUint64)

		ss.writeMu.Lock()
		err := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err, errSyncFrameSeqExhausted) {
			t.Fatalf("exhausted sendSeq err = %v, want %v", err, errSyncFrameSeqExhausted)
		}
		if !sendAC.writeDesynced.Load() {
			t.Fatal("exhausted sendSeq must latch writeDesynced")
		}
		if len(fc.writes) != 0 {
			t.Fatalf("exhausted sendSeq wrote %d frames, want 0", len(fc.writes))
		}
		if got := sendAC.sendSeq.Load(); got != math.MaxUint64 {
			t.Fatalf("exhausted sendSeq wrapped to %d, want MaxUint64", got)
		}
		ss.writeMu.Lock()
		err2 := ss.writeFrameLocked(sendAC, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(err2, net.ErrClosed) {
			t.Fatalf("write after exhaustion = %v, want %v", err2, net.ErrClosed)
		}
	})

	t.Run("advisory_sendCapabilities_disconnects_only_on_desync", func(t *testing.T) {
		// Zero-byte failure: advisory sendCapabilities leaves connection open.
		fc0 := &faultInjectConn19450{
			steps: []faultWriteStep19450{{n: 0, err: errors.New("zero-byte fail")}},
		}
		ss0 := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		ac0 := &authConn{Conn: fc0, writeKey: key}
		ss0.mu.Lock()
		ss0.conn0 = ac0
		ss0.stats.Connected.Store(true)
		ss0.mu.Unlock()

		ss0.sendCapabilities(ac0)
		if !ss0.IsConnected() || fc0.closed.Load() || ac0.sendSeq.Load() != 0 {
			t.Fatalf("zero-byte sendCapabilities tore down or advanced seq: connected=%v closed=%v seq=%d",
				ss0.IsConnected(), fc0.closed.Load(), ac0.sendSeq.Load())
		}

		// Partial-write failure: advisory sendCapabilities disconnects via
		// disconnectIfWriteDesynced and stamps noteDrop.
		fc1 := &faultInjectConn19450{
			steps: []faultWriteStep19450{{n: 6, err: io.ErrShortWrite}},
		}
		ss1 := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		ac1 := &authConn{Conn: fc1, writeKey: key}
		ss1.mu.Lock()
		ss1.conn0 = ac1
		ss1.stats.Connected.Store(true)
		ss1.mu.Unlock()

		ss1.sendCapabilities(ac1)
		if ss1.IsConnected() || !fc1.closed.Load() || !ac1.writeDesynced.Load() {
			t.Fatalf("partial-write sendCapabilities did not disconnect: connected=%v closed=%v desynced=%v",
				ss1.IsConnected(), fc1.closed.Load(), ac1.writeDesynced.Load())
		}
		reason, dropErr := ac1.diag.drop()
		if reason != "capabilities write failed" || !errors.Is(dropErr, io.ErrShortWrite) {
			t.Fatalf("sendCapabilities noteDrop = (%q, %v), want (%q, %v)", reason, dropErr, "capabilities write failed", io.ErrShortWrite)
		}
	})
}

// TestPartialWritePreservesPeerClosedDrainAndNoteDrop19450 pins the two
// #18521/#18525 teardown invariants alongside #19450 partial-write protection:
//  1. When peerClosed is already set while receiveLoop is draining unread peer
//     frames, a partial write latches writeDesynced (blocking all further
//     writes) without closing the socket out from under receiveLoop.
//  2. When both sendLoop and receiveLoop are active and sendLoop hits a
//     partial-write timeout against a stalled peer, sendLoop wins noteDrop
//     attribution ("queued frame write failed" + timeout) instead of
//     receiveLoop waking early with "header: connection closed locally", and
//     the peer's kernel still observes abortive RST (TCP_CLOSE).
func TestPartialWritePreservesPeerClosedDrainAndNoteDrop19450(t *testing.T) {
	t.Run("peerClosed_partial_write_preserves_receive_drain", func(t *testing.T) {
		localConn, peerConn := tcpPair(t)
		keyI2R := []byte("19450-peerclosed-i2r-key-32bytes")
		keyR2I := []byte("19450-peerclosed-r2i-key-32bytes")

		// Wrap localConn so one write returns a partial write error while
		// reads still come straight from the real TCP socket.
		fc := &faultInjectConn19450{
			Conn:  localConn,
			steps: []faultWriteStep19450{{n: 8, err: io.ErrShortWrite}},
		}
		ss := NewSessionSync(":0", "10.0.0.2:4785", &mockSweepDP{})
		ac := &authConn{Conn: fc, readKey: keyI2R, writeKey: keyR2I}
		peerAC := &authConn{Conn: peerConn, readKey: keyR2I, writeKey: keyI2R}

		// Queue 3 sealed frames from the peer, then close the peer write side
		// (FIN) and mark peerClosed=true just as the #18521 watchdog does while
		// receiveLoop is still draining the receive queue.
		var delivered atomic.Int64
		ss.OnFenceReceived = func() FenceResult {
			delivered.Add(1)
			return FenceResult{}
		}
		for range 3 {
			raw := peerAC.sealFrame(encodeRawMessage(syncMsgFence, nil))
			if _, err := peerConn.Write(raw); err != nil {
				t.Fatalf("peer write fence: %v", err)
			}
		}
		if err := peerConn.Close(); err != nil {
			t.Fatalf("peer close: %v", err)
		}
		ac.diag.peerClosed.Store(true)

		ss.mu.Lock()
		ss.conn0 = ac
		ss.stats.Connected.Store(true)
		ss.mu.Unlock()

		// A writer hits a partial write error and calls disconnectConn. Because
		// peerClosed is set, the socket MUST stay open for receiveLoop to drain
		// all 3 unread peer frames, while writeDesynced blocks further writes.
		ss.writeMu.Lock()
		werr := ss.writeFrameLocked(ac, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(werr, io.ErrShortWrite) {
			t.Fatalf("partial write err = %v, want %v", werr, io.ErrShortWrite)
		}
		ss.disconnectConn(ac, "liveness keepalive write failed", werr)

		if fc.closed.Load() {
			t.Fatal("partial write on peerClosed conn closed the socket out from under receiveLoop")
		}
		if !ac.writeDesynced.Load() {
			t.Fatal("partial write on peerClosed conn must still latch writeDesynced")
		}
		if got := ac.diag.writesDeferred.Load(); got != 1 {
			t.Fatalf("writesDeferred = %d, want 1", got)
		}
		ss.writeMu.Lock()
		werr2 := ss.writeFrameLocked(ac, syncMsgHeartbeat, nil, nil)
		ss.writeMu.Unlock()
		if !errors.Is(werr2, net.ErrClosed) {
			t.Fatalf("subsequent write after peerClosed desync = %v, want %v", werr2, net.ErrClosed)
		}

		// Now run receiveLoop: it must drain all 3 unread frames cleanly before
		// seeing EOF.
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			ss.receiveLoop(ctx, ac)
		}()
		t.Cleanup(func() {
			cancel()
			_ = ac.Close()
			<-done
		})

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("receiveLoop did not finish draining peerClosed socket")
		}
		if got := delivered.Load(); got != 3 {
			t.Fatalf("drained peer fences = %d, want 3 (socket was closed before drain completed)", got)
		}
		if ac.recvSeq != 3 {
			t.Fatalf("drained recvSeq = %d, want 3", ac.recvSeq)
		}
	})

	t.Run("active_sendLoop_and_receiveLoop_preserves_caller_noteDrop_attribution", func(t *testing.T) {
		logs := captureSyncLogs18521(t)
		local, peer := tcpPair18521(t)
		ss := NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
		key := []byte("19450-send-recv-attribution-key!")
		ac := &authConn{Conn: local, readKey: key, writeKey: key}
		ac.diag.installedMono.Store(MonotonicNanos())
		ss.installConn(0, ac)

		ctx, cancel := context.WithCancel(context.Background())
		recvDone := make(chan struct{})
		ss.wg.Add(2)
		go func() {
			defer ss.wg.Done()
			defer close(recvDone)
			ss.receiveLoop(ctx, ac)
		}()
		go func() {
			defer ss.wg.Done()
			ss.sendLoop(ctx)
		}()
		defer ss.wg.Wait()
		defer cancel()

		// Fill the stalled peer's buffers so sendLoop hits a mid-frame write
		// timeout while receiveLoop is actively blocked reading headers.
		frame := encodeRawMessage(250, make([]byte, 64*1024))
		for i := range 64 {
			if !ss.enqueueQueuedFrame(append([]byte(nil), frame...)) {
				t.Fatalf("send queue refused frame %d", i)
			}
		}

		if !waitFor18521(t, syncWriteDeadline+5*time.Second, func() bool { return ss.getActiveConn() == nil }) {
			t.Fatal("sendLoop did not tear down stalled connection on write timeout")
		}
		select {
		case <-recvDone:
		case <-time.After(3 * time.Second):
			t.Fatal("receiveLoop did not exit after sendLoop teardown")
		}

		// Caller (sendLoop) must win first-writer-wins noteDrop attribution —
		// NOT receiveLoop waking on net.ErrClosed.
		reason, dropErr := ac.diag.drop()
		if reason != "queued frame write failed" {
			t.Fatalf("noteDrop reason = %q (err=%v), want %q (receiveLoop stole attribution)",
				reason, dropErr, "queued frame write failed")
		}
		if dropErr == nil || !strings.Contains(dropErr.Error(), "i/o timeout") {
			t.Fatalf("noteDrop err = %v, want i/o timeout", dropErr)
		}

		// Peer's kernel must still observe abortive RST (TCP_CLOSE).
		var state uint8
		reached := waitFor18521(t, time.Second, func() bool {
			state = kernelState18521(t, peer)
			return state == linuxTCPStateClose
		})
		if !reached {
			t.Fatalf("stalled peer TCP state = %d, want TCP_CLOSE (%d)", state, linuxTCPStateClose)
		}

		lines := logs.lines("fabric 0 disconnected")
		if len(lines) != 1 || !strings.Contains(lines[0], `reason="queued frame write failed"`) {
			t.Fatalf("unexpected disconnect log lines:\n%s", logs.String())
		}
	})
}
