package nfqueue

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	reinjectMsgSubmitBatch = 1
	reinjectMsgCancel      = 2
	reinjectMsgAnnounce    = 3
	reinjectMsgAdmit       = 11
	reinjectMsgComplete    = 12
	// reinjectCompleteAck is the #14678 per-frame application
	// acknowledgement: Go sends it only after a full completion frame
	// is buffered locally, and Rust ack_ready waits for it.
	reinjectCompleteAck   = 0xAC
	reinjectMaxFrames     = 64
	reinjectMaxData       = 65535
	reinjectMaxMessage    = 1 << 20
	reinjectMaxQueues     = 128
	reinjectMaxRunID      = 64
	reinjectOriginInet    = 1
	reinjectOriginBridge  = 2
	reinjectOriginForward = 1
	reinjectOriginInput   = 2
	// The complete post-payload P-MECH suffix, including the absolute
	// CLOCK_MONOTONIC acknowledgement deadline and its clock id.
	reinjectDeadlineClockMonotonic = 1
	reinjectMaxAckDeadline         = time.Second
	reinjectSubmitPMechTailLen     = 81
	reinjectDefaultTimeout         = 5 * time.Millisecond
	reinjectMaxPendingCompletions  = 4096

	// ReinjectSubmitFlagForward mirrors the Rust SUBMIT_FLAG_FORWARD bit:
	// the submitting plane asks the worker to convert a successful D13/D14
	// adjudication into a leased adjudicated-TUN write (#9506 S9.5). It is
	// exported for the daemon wiring and pipeline tests.
	ReinjectSubmitFlagForward = 0x04

	// Rust admission refusal reasons are closed-world values. Unknown bytes
	// are version skew and must never be treated as ADMIT_OK.
	reinjectAdmitOK               = 0
	reinjectAdmitStale            = 1
	reinjectAdmitFull             = 2
	reinjectAdmitBadLease         = 3
	reinjectAdmitShutdown         = 4
	reinjectAdmitBridge           = 5
	reinjectAdmitInputHook        = 6
	reinjectAdmitNonDryRun        = 7
	reinjectAdmitNoGeneration     = 11
	reinjectAdmitTunnelRowMissing = 12
)

func reinjectMonotonicNanos() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("nfqueue: read CLOCK_MONOTONIC: %w", err)
	}
	now := ts.Nano()
	if now <= 0 {
		return 0, errors.New("nfqueue: CLOCK_MONOTONIC returned an invalid sample")
	}
	return uint64(now), nil
}

func stampReinjectDeadline(ackDeadline time.Duration) (uint64, error) {
	return stampReinjectDeadlineWithClock(ackDeadline, unix.ClockGettime)
}

func stampReinjectDeadlineWithClock(
	ackDeadline time.Duration,
	clockGettime func(int32, *unix.Timespec) error,
) (uint64, error) {
	if ackDeadline <= 0 || ackDeadline > reinjectMaxAckDeadline {
		return 0, fmt.Errorf("nfqueue: ack deadline %s outside (0,%s]", ackDeadline, reinjectMaxAckDeadline)
	}
	var ts unix.Timespec
	if err := clockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("nfqueue: read CLOCK_MONOTONIC: %w", err)
	}
	now := ts.Nano()
	if now <= 0 {
		return 0, errors.New("nfqueue: CLOCK_MONOTONIC returned an invalid sample")
	}
	deadline := uint64(now)
	delta := uint64(ackDeadline)
	if delta > ^uint64(0)-deadline {
		return 0, errors.New("nfqueue: monotonic ack deadline overflow")
	}
	return deadline + delta, nil
}

// ReinjectQueueEpoch is the allocator identity the Rust authority accepts for
// one NFQUEUE. It intentionally lives in nfqueue so the socket client does not
// create a package cycle with the userspace manager.
type ReinjectQueueEpoch struct {
	Queue uint16
	Epoch uint64
}

// SocketReinjectSubmitter is the dedicated Go↔Rust data-plane handoff. It
// never uses the JSON control socket. The submit and completion streams are
// independently serialized so a slow completion reader cannot block submit
// admission, while every request remains bounded by the wire caps.
type SocketReinjectSubmitter struct {
	submitPath   string
	completePath string
	timeout      time.Duration

	// peerVerify checks the helper peer on a freshly dialed stream
	// before any byte is written. Nil selects verifyReinjectPeer16052;
	// tests substitute a foreign-credential decision because a
	// non-root test binary cannot manufacture a foreign-uid peer.
	peerVerify func(path string, conn net.Conn) error

	submitMu        sync.Mutex
	submit          net.Conn
	announceSet     bool
	announcePayload []byte

	completeMu          sync.Mutex
	complete            net.Conn
	completeBuf         []byte
	readScratch         []byte
	readDeadlineArmed   bool
	pendingCompletions  []ReinjectCompletion
	completeErr         error
	asyncMode           bool
	asyncModeAtomic     atomic.Bool
	readerRunning       bool
	readerRunningAtomic atomic.Bool
	readerStopCh        chan struct{}
	readerDoneCh        chan struct{}
	completeNotify      chan struct{}
	drainSignal         chan struct{}
	closed              bool
}

func (s *SocketReinjectSubmitter) readTimeout() time.Duration {
	if s.timeout > 0 {
		return s.timeout
	}
	return reinjectDefaultTimeout
}

func isClosedChan(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (s *SocketReinjectSubmitter) signalCompleteNotifyLocked() {
	if s.completeNotify == nil {
		return
	}
	select {
	case s.completeNotify <- struct{}{}:
	default:
	}
}

// StartCompletionReader enables event-driven completion delivery and returns a
// 1-buffered notification channel signaled whenever completions or stream
// errors arrive (#19392). Dialing stays lazy until SubmitAdjudicated connects
// or pending work requires it.
func (s *SocketReinjectSubmitter) StartCompletionReader() <-chan struct{} {
	if s == nil {
		return nil
	}
	s.completeMu.Lock()
	defer s.completeMu.Unlock()
	if s.closed {
		return nil
	}
	if s.completeNotify == nil {
		s.completeNotify = make(chan struct{}, 1)
	}
	if s.drainSignal == nil {
		s.drainSignal = make(chan struct{}, 1)
	}
	s.asyncMode = true
	s.asyncModeAtomic.Store(true)
	if s.complete != nil && !s.readerRunning {
		s.spawnCompletionReaderLocked()
	}
	return s.completeNotify
}

// HasBufferedCompletions reports whether decoded completions or a latched
// completion stream error are already queued for immediate Poll consumption.
func (s *SocketReinjectSubmitter) HasBufferedCompletions() bool {
	if s == nil {
		return false
	}
	s.completeMu.Lock()
	has := len(s.pendingCompletions) > 0 || s.completeErr != nil
	s.completeMu.Unlock()
	return has
}

// StopCompletionReader halts and joins the background completion reader without
// closing the submit stream or marking the submitter permanently closed.
func (s *SocketReinjectSubmitter) StopCompletionReader() {
	if s == nil {
		return
	}
	s.completeMu.Lock()
	done := s.stopCompletionReaderLocked()
	s.completeMu.Unlock()
	if done != nil {
		<-done
	}
}

func (s *SocketReinjectSubmitter) stopCompletionReaderLocked() chan struct{} {
	s.asyncMode = false
	s.asyncModeAtomic.Store(false)
	if s.readerStopCh != nil && !isClosedChan(s.readerStopCh) {
		close(s.readerStopCh)
	}
	if s.complete != nil {
		_ = s.complete.Close()
		s.complete = nil
		s.readDeadlineArmed = false
	}
	if !s.readerRunning {
		return nil
	}
	return s.readerDoneCh
}

func (s *SocketReinjectSubmitter) ensureCompletionReader() {
	if !s.asyncModeAtomic.Load() || s.readerRunningAtomic.Load() {
		return
	}
	s.completeMu.Lock()
	if s.asyncMode && !s.readerRunning && !s.closed {
		s.spawnCompletionReaderLocked()
	}
	s.completeMu.Unlock()
}

func (s *SocketReinjectSubmitter) spawnCompletionReaderLocked() {
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	s.readerStopCh = stopCh
	s.readerDoneCh = doneCh
	s.readerRunning = true
	s.readerRunningAtomic.Store(true)
	adoptedConn := s.complete
	adoptedBuf := s.completeBuf
	s.completeBuf = nil
	s.readDeadlineArmed = false
	go s.completeReaderLoop(stopCh, doneCh, adoptedConn, adoptedBuf)
}

// NewSocketReinjectSubmitter constructs a lazy two-socket client. Dialing is
// deferred until the first operation so daemon startup can order helper spawn
// before capture admission without an unbounded retry loop.
func NewSocketReinjectSubmitter(submitPath, completePath string) (*SocketReinjectSubmitter, error) {
	if strings.TrimSpace(submitPath) == "" || strings.TrimSpace(completePath) == "" {
		return nil, errors.New("nfqueue: reinject socket paths are required")
	}
	return &SocketReinjectSubmitter{
		submitPath:   submitPath,
		completePath: completePath,
		timeout:      5 * time.Millisecond,
	}, nil
}

// errUntrustedReinjectPeer16052 marks a reinject helper peer that is
// neither root nor this daemon. It is a sentinel so callers can tell
// "the socket is held by a squatter" from "the helper is not up yet".
var errUntrustedReinjectPeer16052 = errors.New("nfqueue: reinject socket peer is not privileged")

// reinjectGetsockoptUcred16052 is the SO_PEERCRED syscall, seamed so a
// test can force a read failure (see readReinjectPeerCred16052).
var reinjectGetsockoptUcred16052 = unix.GetsockoptUcred

func (s *SocketReinjectSubmitter) dial(path string) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", path, s.timeout)
	if err != nil {
		return nil, err
	}
	// #16052: verify the peer BEFORE any byte (ANNOUNCE, a decrypted
	// payload, or a completion poll) crosses. SO_PEERCRED is answered
	// by the kernel for this connection, so swapping the socket path
	// between dial and check cannot defeat it; a squatter in a
	// non-default writable/sticky socket dir is refused here instead
	// of receiving payloads and returning spoofed completions.
	verify := s.peerVerify
	if verify == nil {
		verify = verifyReinjectPeer16052
	}
	if err := verify(path, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// verifyReinjectPeer16052 reads SO_PEERCRED from an AF_UNIX connection
// and refuses a peer that is neither root nor this process's own euid
// (mirrors verifyUnixPeerIsPrivileged for the control/session/event
// sockets in pkg/dataplane/userspace). The euid arm lets a non-root
// test binary drive the real path against a socket it binds itself;
// in production both ends are root.
func verifyReinjectPeer16052(path string, conn net.Conn) error {
	cred, err := readReinjectPeerCred16052(path, conn)
	if err != nil {
		return err
	}
	return reinjectPeerTrustError16052(path, cred, uint32(os.Geteuid()))
}

// readReinjectPeerCred16052 asks the kernel who is on the other end.
// It NEVER substitutes a zero value for a failed read — a zeroed
// unix.Ucred has Uid 0, which the trust decision accepts as root, so
// swallowing the error would fail OPEN. Every failure is returned.
func readReinjectPeerCred16052(path string, conn net.Conn) (*unix.Ucred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an AF_UNIX connection (%T), so its peer cannot be identified",
			errUntrustedReinjectPeer16052, path, conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: obtain raw connection: %v", errUntrustedReinjectPeer16052, path, err)
	}
	var (
		cred    *unix.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = reinjectGetsockoptUcred16052(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, fmt.Errorf("%w: %s: read peer credentials: %v", errUntrustedReinjectPeer16052, path, err)
	}
	if credErr != nil {
		return nil, fmt.Errorf("%w: %s: read peer credentials: %v", errUntrustedReinjectPeer16052, path, credErr)
	}
	if cred == nil {
		return nil, fmt.Errorf("%w: %s: kernel returned no peer credentials", errUntrustedReinjectPeer16052, path)
	}
	return cred, nil
}

// reinjectPeerTrustError16052 is the trust DECISION, split from the
// syscall shell so a test can supply the hostile (foreign-uid) case a
// non-root binary cannot manufacture as a real connection.
func reinjectPeerTrustError16052(path string, cred *unix.Ucred, self uint32) error {
	if cred == nil {
		return fmt.Errorf("%w: %s: no peer credentials", errUntrustedReinjectPeer16052, path)
	}
	if cred.Uid != 0 && cred.Uid != self {
		return fmt.Errorf("%w: %s is held by uid %d (pid %d), not root (uid 0) or this daemon (uid %d) — "+
			"refusing to send it ANNOUNCE or decrypted payloads, or to trust its completions",
			errUntrustedReinjectPeer16052, path, cred.Uid, cred.Pid, self)
	}
	return nil
}

// ensureSubmitLocked dials the submit stream and replays the latest authority
// before any new request. A Rust helper restart creates a fresh Unix connection;
// replaying here closes the window where q0 submissions would otherwise be
// refused under an empty authority.
func (s *SocketReinjectSubmitter) ensureSubmitLocked() error {
	if s.submit != nil {
		return nil
	}
	conn, err := s.dial(s.submitPath)
	if err != nil {
		return err
	}
	if s.announceSet {
		if err := writeReinjectMessage(conn, reinjectMsgAnnounce, s.announcePayload, s.timeout); err != nil {
			_ = conn.Close()
			return err
		}
	}
	s.submit = conn
	return nil
}

func (s *SocketReinjectSubmitter) SubmitAdjudicated(frames []AdjudicatedFrame) ([]ReinjectAdmission, error) {
	if s == nil {
		return nil, errors.New("nfqueue: nil reinject socket client")
	}
	if len(frames) == 0 {
		return nil, nil
	}
	if len(frames) > reinjectMaxFrames {
		return nil, fmt.Errorf("nfqueue: reinject batch %d exceeds cap %d", len(frames), reinjectMaxFrames)
	}
	payload, err := encodeSubmitBatch(frames)
	if err != nil {
		return nil, err
	}
	s.submitMu.Lock()
	if err := s.ensureSubmitLocked(); err != nil {
		s.submitMu.Unlock()
		return nil, fmt.Errorf("nfqueue: connect reinject submit: %w", err)
	}
	admitPayload, err := s.roundTripLocked(s.submit, reinjectMsgSubmitBatch, payload)
	if err != nil {
		_ = s.submit.Close()
		s.submit = nil
		s.submitMu.Unlock()
		return nil, err
	}
	admissions, err := decodeAdmissions(admitPayload)
	if err != nil {
		_ = s.submit.Close()
		s.submit = nil
		s.submitMu.Unlock()
		return nil, err
	}
	s.submitMu.Unlock()
	// Start the completion reader strictly outside submitMu so submit and
	// completion streams never nest locks (#19392).
	s.ensureCompletionReader()
	return admissions, nil
}

func (s *SocketReinjectSubmitter) popPendingCompletionsLocked(max uint32) []ReinjectCompletion {
	if len(s.pendingCompletions) == 0 || max == 0 {
		return nil
	}
	n := min(int(max), len(s.pendingCompletions))
	var out []ReinjectCompletion
	if n == len(s.pendingCompletions) {
		out = s.pendingCompletions
		s.pendingCompletions = nil
	} else {
		out = s.pendingCompletions[:n:n]
		s.pendingCompletions = s.pendingCompletions[n:]
	}
	if s.drainSignal != nil && len(s.pendingCompletions) < reinjectMaxPendingCompletions {
		select {
		case s.drainSignal <- struct{}{}:
		default:
		}
	}
	return out
}

func (s *SocketReinjectSubmitter) ensureReadScratchLocked() []byte {
	if len(s.readScratch) == 0 {
		s.readScratch = make([]byte, 8192)
	}
	return s.readScratch
}

func (s *SocketReinjectSubmitter) resetCompleteLocked() {
	if s.complete != nil {
		_ = s.complete.Close()
		s.complete = nil
	}
	s.completeBuf = nil
	s.readDeadlineArmed = false
}

// TryDrainReinjectCompletions drains all immediately available completions up
// to max without blocking on an idle completion socket (#19392). When
// hasPending is false and no completion stream is connected yet, it returns
// immediately without dialing.
func (s *SocketReinjectSubmitter) TryDrainReinjectCompletions(max uint32, hasPending bool) ([]ReinjectCompletion, error) {
	if s == nil {
		return nil, errors.New("nfqueue: nil reinject socket client")
	}
	if max == 0 {
		return nil, nil
	}
	s.completeMu.Lock()
	defer s.completeMu.Unlock()
	if out := s.popPendingCompletionsLocked(max); len(out) > 0 {
		return out, nil
	}
	if s.completeErr != nil {
		err := s.completeErr
		s.completeErr = nil
		return nil, err
	}
	if s.asyncMode {
		if hasPending && !s.readerRunning && !s.closed {
			s.spawnCompletionReaderLocked()
		}
		return nil, nil
	}
	if s.complete == nil {
		if !hasPending {
			return nil, nil
		}
		conn, err := s.dial(s.completePath)
		if err != nil {
			return nil, fmt.Errorf("nfqueue: connect reinject complete: %w", err)
		}
		s.complete = conn
		s.readDeadlineArmed = false
	}
	return s.drainCompletionsNonBlockingLocked(max)
}

func (s *SocketReinjectSubmitter) DrainReinjectCompletions(max uint32) ([]ReinjectCompletion, error) {
	if s == nil {
		return nil, errors.New("nfqueue: nil reinject socket client")
	}
	if max == 0 {
		return nil, nil
	}
	s.completeMu.Lock()
	defer s.completeMu.Unlock()
	if out := s.popPendingCompletionsLocked(max); len(out) > 0 {
		return out, nil
	}
	if s.completeErr != nil {
		err := s.completeErr
		s.completeErr = nil
		return nil, err
	}
	if s.asyncMode {
		if !s.readerRunning && !s.closed {
			s.spawnCompletionReaderLocked()
		}
		return nil, nil
	}
	if s.complete == nil {
		conn, err := s.dial(s.completePath)
		if err != nil {
			return nil, fmt.Errorf("nfqueue: connect reinject complete: %w", err)
		}
		s.complete = conn
		s.readDeadlineArmed = false
	}
	// #14678: a zero-byte idle timeout must not destroy the connection.
	// Rust ack_ready commits on socket-buffer write, so closing here
	// destroys completions written between deadline expiry and Close
	// unread, and Go then expires the pending entry as uncertain. The
	// buffered reader below retains the stream across idle timeouts;
	// only a partially consumed frame is treated as an error.
	out, err := s.extractBufferedCompletionsLocked(nil, max)
	if err != nil {
		return nil, err
	}
	if len(out) > 0 {
		if len(out) < int(max) && len(s.pendingCompletions) == 0 {
			return s.drainMoreNonBlockingLocked(out, max)
		}
		return out, nil
	}
	scratch := s.ensureReadScratchLocked()
	timeout := s.readTimeout()
	var partialDeadline time.Time
	for {
		var deadline time.Time
		if len(s.completeBuf) > 0 {
			if partialDeadline.IsZero() {
				partialDeadline = time.Now().Add(timeout)
			}
			deadline = partialDeadline
		} else {
			partialDeadline = time.Time{}
			deadline = time.Now().Add(timeout)
		}
		_ = s.complete.SetReadDeadline(deadline)
		s.readDeadlineArmed = true
		n, readErr := s.complete.Read(scratch)
		if n > 0 {
			s.completeBuf = append(s.completeBuf, scratch[:n]...)
			out, err = s.extractBufferedCompletionsLocked(out, max)
			if err != nil {
				return nil, err
			}
			if len(out) > 0 {
				if len(out) < int(max) && len(s.pendingCompletions) == 0 {
					return s.drainMoreNonBlockingLocked(out, max)
				}
				return out, nil
			}
			continue
		}
		if readErr != nil {
			if isTimeout(readErr) {
				if len(s.completeBuf) == 0 {
					// Zero-byte idle: keep the connection for the
					// next Poll; nothing was consumed.
					return nil, nil
				}
				// Partial header/body consumed and then stalled:
				// with the ack-gated Rust side the frame is not
				// yet committed, but this stream can no longer
				// be trusted to complete it within the drain.
				// Close and surface the error so Poll fails
				// pending work closed instead of expiring it as
				// an ack timeout; Rust releases the batch for
				// redelivery on the next connection.
				s.resetCompleteLocked()
				return nil, fmt.Errorf("nfqueue: read reinject completion: %w", readErr)
			}
			s.resetCompleteLocked()
			return nil, fmt.Errorf("nfqueue: read reinject completion: %w", readErr)
		}
	}
}

func (s *SocketReinjectSubmitter) drainCompletionsNonBlockingLocked(max uint32) ([]ReinjectCompletion, error) {
	out, err := s.extractBufferedCompletionsLocked(nil, max)
	if err != nil {
		return nil, err
	}
	return s.drainMoreNonBlockingLocked(out, max)
}

func (s *SocketReinjectSubmitter) drainMoreNonBlockingLocked(out []ReinjectCompletion, max uint32) ([]ReinjectCompletion, error) {
	for len(out) < int(max) && len(s.pendingCompletions) == 0 && s.complete != nil {
		n, wouldBlock, readErr := s.tryReadNonBlockingLocked()
		if n > 0 {
			s.completeBuf = append(s.completeBuf, s.readScratch[:n]...)
			var err error
			out, err = s.extractBufferedCompletionsLocked(out, max)
			if err != nil {
				if len(out) > 0 {
					s.completeErr = err
					return out, nil
				}
				return nil, err
			}
			continue
		}
		if wouldBlock {
			if len(s.completeBuf) == 0 {
				return out, nil
			}
			// Partial frame started arriving: wait boundedly for the remainder
			// so a stalled mid-frame still fails closed (#14678).
			return s.finishPartialFrameLocked(out, max)
		}
		if readErr != nil {
			s.resetCompleteLocked()
			wrapped := fmt.Errorf("nfqueue: read reinject completion: %w", readErr)
			if len(out) > 0 {
				s.completeErr = wrapped
				return out, nil
			}
			return nil, wrapped
		}
	}
	return out, nil
}

func (s *SocketReinjectSubmitter) finishPartialFrameLocked(out []ReinjectCompletion, max uint32) ([]ReinjectCompletion, error) {
	scratch := s.ensureReadScratchLocked()
	timeout := s.readTimeout()
	deadline := time.Now().Add(timeout)
	for len(s.completeBuf) > 0 && len(out) < int(max) && len(s.pendingCompletions) == 0 && s.complete != nil {
		_ = s.complete.SetReadDeadline(deadline)
		s.readDeadlineArmed = true
		n, readErr := s.complete.Read(scratch)
		if n > 0 {
			prevOut := len(out)
			s.completeBuf = append(s.completeBuf, scratch[:n]...)
			var err error
			out, err = s.extractBufferedCompletionsLocked(out, max)
			if err != nil {
				if len(out) > 0 {
					s.completeErr = err
					return out, nil
				}
				return nil, err
			}
			if len(s.completeBuf) == 0 || len(out) >= int(max) || len(s.pendingCompletions) > 0 {
				return out, nil
			}
			if len(out) > prevOut {
				// Previous partial frame completed; anchor a fresh per-frame
				// deadline for any trailing partial bytes of the next frame.
				deadline = time.Now().Add(timeout)
			}
			continue
		}
		if readErr != nil {
			s.resetCompleteLocked()
			wrapped := fmt.Errorf("nfqueue: read reinject completion: %w", readErr)
			if len(out) > 0 {
				s.completeErr = wrapped
				return out, nil
			}
			return nil, wrapped
		}
	}
	return out, nil
}

func (s *SocketReinjectSubmitter) tryReadNonBlockingLocked() (int, bool, error) {
	if s.complete == nil {
		return 0, false, io.EOF
	}
	scratch := s.ensureReadScratchLocked()
	if s.readDeadlineArmed {
		_ = s.complete.SetReadDeadline(time.Time{})
		s.readDeadlineArmed = false
	}
	if uc, ok := s.complete.(*net.UnixConn); ok {
		raw, err := uc.SyscallConn()
		if err != nil {
			return 0, false, err
		}
		var (
			readN      int
			wouldBlock bool
			readErr    error
		)
		rawErr := raw.Read(func(fd uintptr) bool {
			for {
				n, err := unix.Read(int(fd), scratch)
				if err == unix.EINTR {
					continue
				}
				if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
					wouldBlock = true
					return true
				}
				if err != nil {
					readErr = err
					return true
				}
				if n == 0 {
					readErr = io.EOF
					return true
				}
				readN = n
				return true
			}
		})
		if rawErr != nil {
			return 0, false, rawErr
		}
		return readN, wouldBlock, readErr
	}
	// Fallback for non-UnixConn test transports (e.g. net.Pipe).
	_ = s.complete.SetReadDeadline(time.Now().Add(time.Microsecond))
	s.readDeadlineArmed = true
	n, err := s.complete.Read(scratch)
	if n > 0 {
		return n, false, nil
	}
	if err != nil && isTimeout(err) {
		return 0, true, nil
	}
	return 0, false, err
}

func nextFramedReinjectMessage(buf []byte) (msg []byte, consumed int, ok bool, err error) {
	if len(buf) < 4 {
		return nil, 0, false, nil
	}
	length := binary.BigEndian.Uint32(buf[:4])
	if length == 0 || length > reinjectMaxMessage {
		return nil, 0, false, errors.New("nfqueue: invalid reinject message length")
	}
	total := 4 + int(length)
	if len(buf) < total {
		return nil, 0, false, nil
	}
	return buf[4:total], total, true, nil
}

func decodeCompleteFrame(msg []byte) ([]ReinjectCompletion, error) {
	if len(msg) == 0 {
		return nil, errors.New("nfqueue: empty reinject completion message")
	}
	typ, payload := msg[0], msg[1:]
	if typ != reinjectMsgComplete {
		return nil, fmt.Errorf("nfqueue: unexpected reinject completion type %d", typ)
	}
	return decodeCompletions(payload)
}

func compactCompleteBuf(buf []byte, consumed int) []byte {
	rem := len(buf) - consumed
	if rem == 0 {
		if cap(buf) > 65536 {
			return nil
		}
		return buf[:0]
	}
	copy(buf, buf[consumed:])
	return buf[:rem]
}

// extractBufferedCompletionsLocked decodes all complete framed messages
// currently in completeBuf up to max, acknowledging each complete frame with
// 0xAC and retaining any surplus in pendingCompletions (#13234, #14678, #19392).
func (s *SocketReinjectSubmitter) extractBufferedCompletionsLocked(out []ReinjectCompletion, max uint32) ([]ReinjectCompletion, error) {
	timeout := s.readTimeout()
	for len(out) < int(max) && len(s.pendingCompletions) == 0 {
		msg, consumed, ok, err := nextFramedReinjectMessage(s.completeBuf)
		if err != nil {
			s.resetCompleteLocked()
			return out, err
		}
		if !ok {
			break
		}
		decoded, decErr := decodeCompleteFrame(msg)
		s.completeBuf = compactCompleteBuf(s.completeBuf, consumed)
		if decErr != nil {
			s.resetCompleteLocked()
			return out, decErr
		}
		// #14678: acknowledge only now that the full frame is buffered
		// locally; Rust ack_ready waits for this byte before purging.
		// A failed ack write is not fatal: the frame is already safe
		// locally, and Rust will release/redeliver its copy, whose
		// duplicate Go resolves as a late completion.
		if s.complete != nil {
			_ = s.complete.SetWriteDeadline(time.Now().Add(timeout))
			_, _ = s.complete.Write([]byte{reinjectCompleteAck})
		}
		need := int(max) - len(out)
		if len(decoded) > need {
			out = append(out, decoded[:need]...)
			s.pendingCompletions = append(s.pendingCompletions, decoded[need:]...)
			break
		}
		out = append(out, decoded...)
	}
	return out, nil
}

func (s *SocketReinjectSubmitter) completeReaderLoop(
	stopCh <-chan struct{},
	doneCh chan struct{},
	adoptedConn net.Conn,
	adoptedBuf []byte,
) {
	defer close(doneCh)
	conn := adoptedConn
	if conn == nil {
		var err error
		conn, err = s.dial(s.completePath)
		if err != nil {
			s.completeMu.Lock()
			s.readerRunning = false
			s.readerRunningAtomic.Store(false)
			if !s.closed && !isClosedChan(stopCh) {
				s.completeErr = fmt.Errorf("nfqueue: connect reinject complete: %w", err)
				s.signalCompleteNotifyLocked()
			}
			s.completeMu.Unlock()
			return
		}
		s.completeMu.Lock()
		if s.closed || isClosedChan(stopCh) {
			s.readerRunning = false
			s.readerRunningAtomic.Store(false)
			s.completeMu.Unlock()
			_ = conn.Close()
			return
		}
		s.complete = conn
		s.completeMu.Unlock()
	}

	var scratch [8192]byte
	buf := adoptedBuf
	timeout := s.readTimeout()
	var partialDeadline time.Time
	defer func() {
		_ = conn.Close()
		s.completeMu.Lock()
		if s.complete == conn {
			s.complete = nil
		}
		s.readerRunning = false
		s.readerRunningAtomic.Store(false)
		s.completeMu.Unlock()
	}()

	flushBatch := func(batch []ReinjectCompletion) {
		if len(batch) == 0 {
			return
		}
		s.completeMu.Lock()
		if !s.closed && !isClosedChan(stopCh) {
			s.pendingCompletions = append(s.pendingCompletions, batch...)
			s.signalCompleteNotifyLocked()
		}
		s.completeMu.Unlock()
	}

	processBuf := func() (int, error) {
		var batch []ReinjectCompletion
		framesDecoded := 0
		for {
			msg, consumed, ok, err := nextFramedReinjectMessage(buf)
			if err != nil {
				flushBatch(batch)
				return framesDecoded, err
			}
			if !ok {
				break
			}
			decoded, decErr := decodeCompleteFrame(msg)
			buf = compactCompleteBuf(buf, consumed)
			if decErr != nil {
				flushBatch(batch)
				return framesDecoded, decErr
			}
			_ = conn.SetWriteDeadline(time.Now().Add(timeout))
			_, _ = conn.Write([]byte{reinjectCompleteAck})
			batch = append(batch, decoded...)
			framesDecoded++
		}
		flushBatch(batch)
		return framesDecoded, nil
	}

	if len(buf) > 0 {
		if _, err := processBuf(); err != nil {
			s.completeMu.Lock()
			if !s.closed && !isClosedChan(stopCh) {
				s.completeErr = err
				s.signalCompleteNotifyLocked()
			}
			s.completeMu.Unlock()
			return
		}
	}

	for {
		for {
			s.completeMu.Lock()
			if s.closed || isClosedChan(stopCh) {
				s.completeMu.Unlock()
				return
			}
			full := len(s.pendingCompletions) >= reinjectMaxPendingCompletions
			drainCh := s.drainSignal
			s.completeMu.Unlock()
			if !full {
				break
			}
			select {
			case <-stopCh:
				return
			case <-drainCh:
			}
		}

		if len(buf) > 0 {
			if partialDeadline.IsZero() {
				partialDeadline = time.Now().Add(timeout)
			}
			_ = conn.SetReadDeadline(partialDeadline)
		} else {
			partialDeadline = time.Time{}
			_ = conn.SetReadDeadline(time.Time{})
		}
		n, readErr := conn.Read(scratch[:])
		if n > 0 {
			buf = append(buf, scratch[:n]...)
			framesDecoded, err := processBuf()
			if framesDecoded > 0 {
				// Any completed frame clears the prior partial-frame anchor;
				// trailing bytes of a new frame get a fresh anchored deadline.
				partialDeadline = time.Time{}
			}
			if err != nil {
				s.completeMu.Lock()
				if !s.closed && !isClosedChan(stopCh) {
					s.completeErr = err
					s.signalCompleteNotifyLocked()
				}
				s.completeMu.Unlock()
				return
			}
			continue
		}
		if readErr != nil {
			s.completeMu.Lock()
			if !s.closed && !isClosedChan(stopCh) {
				s.completeErr = fmt.Errorf("nfqueue: read reinject completion: %w", readErr)
				s.signalCompleteNotifyLocked()
			}
			s.completeMu.Unlock()
			return
		}
	}
}

func (s *SocketReinjectSubmitter) CancelReinject(requestIDs []uint64, permitEpoch uint64, scopes []ReinjectQueueScope) ([]uint64, error) {
	if s == nil {
		return nil, errors.New("nfqueue: nil reinject socket client")
	}
	if len(requestIDs) == 0 && permitEpoch == 0 && len(scopes) == 0 {
		return nil, nil
	}
	payload, err := encodeCancel(requestIDs, permitEpoch, scopes)
	if err != nil {
		return nil, err
	}
	s.submitMu.Lock()
	defer s.submitMu.Unlock()
	if err := s.ensureSubmitLocked(); err != nil {
		return nil, fmt.Errorf("nfqueue: connect reinject cancel: %w", err)
	}
	if err := writeReinjectMessage(s.submit, reinjectMsgCancel, payload, s.timeout); err != nil {
		_ = s.submit.Close()
		s.submit = nil
		return nil, fmt.Errorf("nfqueue: write reinject cancel: %w", err)
	}
	return append([]uint64(nil), requestIDs...), nil
}

func (s *SocketReinjectSubmitter) roundTripLocked(conn net.Conn, typ byte, payload []byte) ([]byte, error) {
	if err := writeReinjectMessage(conn, typ, payload, s.timeout); err != nil {
		return nil, fmt.Errorf("nfqueue: write reinject message: %w", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(s.timeout)); err != nil {
		return nil, fmt.Errorf("nfqueue: set reinject read deadline: %w", err)
	}
	responseType, response, err := readReinjectMessage(conn)
	if err != nil {
		return nil, fmt.Errorf("nfqueue: read reinject admission: %w", err)
	}
	if responseType != reinjectMsgAdmit {
		return nil, fmt.Errorf("nfqueue: unexpected reinject response type %d", responseType)
	}
	return response, nil
}

// AnnounceReinject publishes the current permit/queue authority and its
// run/generation join key on the persistent submit stream. Unlike submit/
// cancel it has no response frame; subsequent submits still receive their
// normal ADMIT response.
func (s *SocketReinjectSubmitter) AnnounceReinject(runID string, generation, permitEpoch uint64, permitOpen bool, epochs []ReinjectQueueEpoch) error {
	if s == nil {
		return errors.New("nfqueue: nil reinject socket client")
	}
	payload, err := encodeAnnounce(runID, generation, permitEpoch, permitOpen, epochs)
	if err != nil {
		return err
	}
	s.submitMu.Lock()
	defer s.submitMu.Unlock()
	s.announceSet = true
	s.announcePayload = append(s.announcePayload[:0], payload...)
	existing := s.submit != nil
	if err := s.ensureSubmitLocked(); err != nil {
		return fmt.Errorf("nfqueue: connect reinject announce: %w", err)
	}
	if existing {
		if err := writeReinjectMessage(s.submit, reinjectMsgAnnounce, payload, s.timeout); err != nil {
			_ = s.submit.Close()
			s.submit = nil
			return fmt.Errorf("nfqueue: write reinject announce: %w", err)
		}
	}
	return nil
}

// Close releases both lazy streams. It is idempotent and is called while a
// staged generation is retired so no descriptor survives a failed apply.
func (s *SocketReinjectSubmitter) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	s.submitMu.Lock()
	if s.submit != nil {
		if err := s.submit.Close(); err != nil {
			firstErr = err
		}
		s.submit = nil
	}
	s.submitMu.Unlock()
	s.completeMu.Lock()
	s.closed = true
	var completeCloseErr error
	if s.complete != nil && !s.readerRunning {
		completeCloseErr = s.complete.Close()
		s.complete = nil
	}
	done := s.stopCompletionReaderLocked()
	s.completeMu.Unlock()
	if done != nil {
		<-done
	}
	s.completeMu.Lock()
	s.pendingCompletions = nil
	s.completeBuf = nil
	s.completeErr = nil
	s.completeMu.Unlock()
	if completeCloseErr != nil && firstErr == nil {
		firstErr = completeCloseErr
	}
	return firstErr
}

func encodeAnnounce(runID string, generation, permitEpoch uint64, permitOpen bool, epochs []ReinjectQueueEpoch) ([]byte, error) {
	if len(epochs) > reinjectMaxQueues {
		return nil, fmt.Errorf("nfqueue: reinject authority has %d queues, cap %d", len(epochs), reinjectMaxQueues)
	}
	if !utf8.ValidString(runID) || len(runID) == 0 || len(runID) > reinjectMaxRunID {
		return nil, errors.New("nfqueue: reinject authority requires a bounded UTF-8 run id")
	}
	if generation == 0 {
		return nil, errors.New("nfqueue: reinject authority requires generation")
	}
	if permitOpen && permitEpoch == 0 {
		return nil, errors.New("nfqueue: open reinject authority requires permit epoch")
	}
	out := make([]byte, 0, 1+len(runID)+19+len(epochs)*10)
	out = append(out, byte(len(runID)))
	out = append(out, runID...)
	putU64(&out, generation)
	putU64(&out, permitEpoch)
	if permitOpen {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	putU16(&out, uint16(len(epochs)))
	seen := make(map[uint16]struct{}, len(epochs))
	for _, item := range epochs {
		if item.Queue == 0 || item.Epoch == 0 {
			return nil, errors.New("nfqueue: reinject authority contains zero queue/epoch")
		}
		if _, ok := seen[item.Queue]; ok {
			return nil, fmt.Errorf("nfqueue: duplicate reinject authority queue %d", item.Queue)
		}
		seen[item.Queue] = struct{}{}
		putU16(&out, item.Queue)
		putU64(&out, item.Epoch)
	}
	return out, nil
}

func encodeSubmitBatch(frames []AdjudicatedFrame) ([]byte, error) {
	out := make([]byte, 2, 2+len(frames)*(128+reinjectSubmitPMechTailLen))
	binary.BigEndian.PutUint16(out, uint16(len(frames)))
	for _, item := range frames {
		if item.DeadlineMonoNS == 0 || item.DeadlineClockID != reinjectDeadlineClockMonotonic {
			return nil, errors.New("nfqueue: invalid reinject monotonic deadline")
		}
		if item.Frame.Packet == nil {
			return nil, errors.New("nfqueue: nil packet in reinject batch")
		}
		family, hook, err := originWire(item.Origin)
		if err != nil {
			return nil, err
		}
		if item.Origin.OwnedIfindex == 0 {
			return nil, errors.New("nfqueue: reinject origin ifindex is required")
		}
		if item.Origin.IsVRFEnslaved() {
			return nil, errors.New("nfqueue: VRF-enslaved capture origin cannot be submitted to main-table reinject")
		}
		owner, stn := item.Origin.Owner, item.Origin.STN
		if len(owner) > 64 || len(stn) > 16 || owner == "" || stn == "" || !utf8.ValidString(owner) || !utf8.ValidString(stn) {
			return nil, errors.New("nfqueue: invalid reinject origin owner/STN")
		}
		data := item.Frame.Packet.Payload()
		if len(data) == 0 || len(data) > reinjectMaxData {
			return nil, fmt.Errorf("nfqueue: reinject payload length %d outside 1..%d", len(data), reinjectMaxData)
		}
		putU64(&out, item.Lease.RequestID)
		putU64(&out, item.Lease.PermitEpoch)
		putU64(&out, item.Lease.QueueEpoch)
		putU16(&out, item.Lease.QueueNumber)
		putU64(&out, flowTag(item.Frame.FlowKey))
		out = append(out, item.Flags, family, hook)
		putU32(&out, item.Origin.OwnedIfindex)
		out = append(out, byte(len(owner)))
		out = append(out, owner...)
		out = append(out, byte(len(stn)))
		out = append(out, stn...)
		putU32(&out, uint32(len(data)))
		out = append(out, data...)
		// Keep this tail after data: Rust's strict decoder uses the exact
		// data length and fixed advisory suffix as the frame boundary.
		putU64(&out, item.Frame.SnapshotGeneration)
		putU64(&out, item.Frame.ConfigGeneration)
		putU32(&out, item.Frame.FIBGeneration)
		putU32(&out, item.ZoneID)
		putU32(&out, item.IfID)
		putU64(&out, item.Frame.PMechInventoryGeneration)
		putU32(&out, item.Frame.PMechInventoryFIBGeneration)
		out = append(out, item.Frame.PMechPolicyIdentity[:]...)
		putU64(&out, item.DeadlineMonoNS)
		out = append(out, item.DeadlineClockID)
	}
	if len(out)+1 > reinjectMaxMessage {
		return nil, errors.New("nfqueue: reinject message exceeds cap")
	}
	return out, nil
}

func encodeCancel(ids []uint64, permit uint64, scopes []ReinjectQueueScope) ([]byte, error) {
	if len(ids) > 65535 || len(scopes) > 65535 {
		return nil, errors.New("nfqueue: reinject cancel scope too large")
	}
	var flags byte
	if len(ids) != 0 {
		flags |= 0x01
	}
	if permit != 0 {
		flags |= 0x02
	}
	if len(scopes) != 0 {
		flags |= 0x04
	}
	out := []byte{flags}
	if flags&0x01 != 0 {
		putU16(&out, uint16(len(ids)))
		for _, id := range ids {
			putU64(&out, id)
		}
	}

	if flags&0x02 != 0 {
		putU64(&out, permit)
	}
	if flags&0x04 != 0 {
		putU16(&out, uint16(len(scopes)))
		for _, scope := range scopes {
			putU16(&out, scope.QueueNumber)
			putU64(&out, scope.QueueEpoch)
		}
	}
	return out, nil
}
func reinjectAdmissionReasonValid(reason byte) bool {
	switch reason {
	case reinjectAdmitOK, reinjectAdmitStale, reinjectAdmitFull,
		reinjectAdmitBadLease, reinjectAdmitShutdown, reinjectAdmitBridge,
		reinjectAdmitInputHook, reinjectAdmitNonDryRun,
		reinjectAdmitNoGeneration, reinjectAdmitTunnelRowMissing:
		return true
	default:
		return false
	}
}

func decodeAdmissions(payload []byte) ([]ReinjectAdmission, error) {
	if len(payload) < 2 {
		return nil, errors.New("nfqueue: truncated reinject admissions")
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	if n > reinjectMaxFrames {
		return nil, errors.New("nfqueue: too many reinject admissions")
	}
	off := 2
	out := make([]ReinjectAdmission, 0, n)
	for i := 0; i < n; i++ {
		if off+34 > len(payload) {
			return nil, errors.New("nfqueue: truncated reinject admission row")
		}
		row := ReinjectAdmission{
			RequestID:    binary.BigEndian.Uint64(payload[off : off+8]),
			PermitEpoch:  binary.BigEndian.Uint64(payload[off+8 : off+16]),
			QueueEpoch:   binary.BigEndian.Uint64(payload[off+16 : off+24]),
			QueueNumber:  binary.BigEndian.Uint16(payload[off+24 : off+26]),
			Family:       payload[off+26],
			Hook:         payload[off+27],
			OwnedIfindex: binary.BigEndian.Uint32(payload[off+28 : off+32]),
			Admitted:     payload[off+32] == 1,
			ReasonCode:   payload[off+33],
		}
		row.Reason = fmt.Sprintf("reason-%d", row.ReasonCode)
		if row.ReasonCode != reinjectAdmitOK {
			row.Admitted = false
		}
		if !reinjectAdmissionReasonValid(row.ReasonCode) {
			row.Reason = fmt.Sprintf("version-skew reason-%d", row.ReasonCode)
		}
		out = append(out, row)
		off += 34
	}
	if off != len(payload) {
		return nil, errors.New("nfqueue: trailing reinject admissions")
	}
	return out, nil
}

func decodeCompletions(payload []byte) ([]ReinjectCompletion, error) {
	if len(payload) < 2 {
		return nil, errors.New("nfqueue: truncated reinject completions")
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	if n > reinjectMaxFrames {
		return nil, errors.New("nfqueue: too many reinject completions")
	}
	off := 2
	out := make([]ReinjectCompletion, 0, n)
	for i := 0; i < n; i++ {
		if off+37 > len(payload) {
			return nil, errors.New("nfqueue: truncated reinject completion row")
		}
		row := ReinjectCompletion{
			RequestID:    binary.BigEndian.Uint64(payload[off : off+8]),
			PermitEpoch:  binary.BigEndian.Uint64(payload[off+8 : off+16]),
			QueueEpoch:   binary.BigEndian.Uint64(payload[off+16 : off+24]),
			QueueNumber:  binary.BigEndian.Uint16(payload[off+24 : off+26]),
			Family:       payload[off+26],
			Hook:         payload[off+27],
			OwnedIfindex: binary.BigEndian.Uint32(payload[off+28 : off+32]),
			Outcome:      decodeOutcome(payload[off+32]),
			BytesWritten: binary.BigEndian.Uint32(payload[off+33 : off+37]),
		}
		if row.Outcome == "" {
			return nil, errors.New("nfqueue: unknown reinject completion outcome")
		}
		out = append(out, row)
		off += 37
	}
	if off != len(payload) {
		return nil, errors.New("nfqueue: trailing reinject completions")
	}
	return out, nil
}

func decodeOutcome(code byte) CompletionOutcome {
	switch code {
	case 1:
		return CompletionWritten
	case 2:
		return CompletionStale
	case 3:
		return CompletionCancelled
	case 4:
		return CompletionRefused
	case 5:
		return CompletionUncertain
	case 6:
		return CompletionFenced
	case 7:
		return CompletionDenied
	case 8:
		return CompletionAccepted
	case 9:
		return CompletionWouldReinject
	case 10:
		return CompletionWouldPermit
	default:
		return ""
	}
}

func originWire(origin CaptureOrigin) (byte, byte, error) {
	var family byte
	switch origin.Family {
	case CaptureFamilyInet:
		family = reinjectOriginInet
	case CaptureFamilyBridge:
		family = reinjectOriginBridge
	default:
		return 0, 0, fmt.Errorf("nfqueue: unsupported reinject family %q", origin.Family)
	}
	var hook byte
	switch origin.Hook {
	case CaptureHookForward:
		hook = reinjectOriginForward
	case CaptureHookInput:
		hook = reinjectOriginInput
	default:
		return 0, 0, fmt.Errorf("nfqueue: unsupported reinject hook %q", origin.Hook)
	}
	return family, hook, nil
}

func flowTag(flow string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(flow))
	return h.Sum64()
}

func putU16(out *[]byte, value uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], value)
	*out = append(*out, b[:]...)
}
func putU32(out *[]byte, value uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], value)
	*out = append(*out, b[:]...)
}
func putU64(out *[]byte, value uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], value)
	*out = append(*out, b[:]...)
}

func writeReinjectMessage(conn net.Conn, typ byte, payload []byte, timeout time.Duration) error {
	if len(payload)+1 > reinjectMaxMessage {
		return errors.New("nfqueue: reinject message exceeds cap")
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	var header [5]byte
	binary.BigEndian.PutUint32(header[:4], uint32(len(payload)+1))
	header[4] = typ
	if err := writeReinjectBytes(conn, header[:]); err != nil {
		return err
	}
	return writeReinjectBytes(conn, payload)
}

func writeReinjectBytes(conn net.Conn, data []byte) error {
	for len(data) != 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readReinjectMessage(conn net.Conn) (byte, []byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > reinjectMaxMessage {
		return 0, nil, errors.New("nfqueue: invalid reinject message length")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, err
	}
	return body[0], body[1:], nil
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
