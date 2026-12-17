package userspace

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// errSessionSocketNotConfigured marks a deterministic-local unsent failure when
// a session-socket round trip is invoked without a configured socket path.
var errSessionSocketNotConfigured = errors.New("session socket not configured")

// errHelperDeadlineNotArmed marks a fail-closed refusal when roundTrip is
// called without a deadline-arming policy: every helper-socket round trip must
// carry an explicit bounded deadline (#8526/#17312).
var errHelperDeadlineNotArmed = errors.New("userspace helper round trip requires a deadline arm")

// marshalControlRequest serializes a ControlRequest to JSON before dialing a
// helper socket. It is a package var (never mutated in production) so unit
// tests can deterministically exercise the unsent-encode path across all four
// helper-socket entry points without mutating wire structs.
var marshalControlRequest = func(req *ControlRequest) ([]byte, error) {
	return json.Marshal(req)
}

// rpcFailureKind is the closed failure classification produced by roundTrip
// (#17312). Every helper-socket entry point (control, session-sync, session-HA,
// ProbeStatus) shares this single transport and layers only its socket-specific
// policy on top of it:
//   - rpcFailNone:     helper answered {"ok":true}.
//   - rpcFailUnsent:   request provably never reached the socket (unconfigured
//     path, JSON marshal error, or > MaxControlRequestBytes).
//   - rpcFailDial:     dialTrustedHelperSocket failed (connect or SO_PEERCRED).
//   - rpcFailWrite:    writing the serialized request failed.
//   - rpcFailRead:     reading/decoding the reply failed (sub-classified by
//     rpcReadFailureKind: cap overflow, EOF, timeout, or other decode/read).
//   - rpcFailRejected: helper answered {"ok":false}; per-socket semantic
//     classification (post-teardown, synced-import prefixes,
//     NeedsControlSocket) runs on this variant ONLY.
type rpcFailureKind uint8

const (
	rpcFailNone rpcFailureKind = iota
	rpcFailUnsent
	rpcFailDial
	rpcFailWrite
	rpcFailRead
	rpcFailRejected
)

// rpcReadFailureKind refines rpcFailRead so every caller agrees on cap
// overflow (#9322), pre-reply EOF (#1961), and deadline expiry (#18293).
type rpcReadFailureKind uint8

const (
	rpcReadOther rpcReadFailureKind = iota
	rpcReadTimeout
	rpcReadEOF
	rpcReadCap
)

// rpcFailure carries the closed roundTrip outcome beside its underlying cause
// and helper rejection metadata.
type rpcFailure struct {
	kind     rpcFailureKind
	readKind rpcReadFailureKind
	err      error
	received bool
	msg      string
	code     string
	class    string
}

func (f rpcFailure) isTransport() bool {
	return f.kind == rpcFailDial || f.kind == rpcFailWrite || f.kind == rpcFailRead
}

func (f rpcFailure) isTimeout() bool {
	if !f.isTransport() {
		return false
	}
	return f.readKind == rpcReadTimeout || isStatusReadTimeout(f.err)
}

// beforeRoundTripDialHook is nil in production; unit tests may install a hook
// to inject deterministic dial latency before dialTrustedHelperSocket runs so
// single-absolute-deadline enforcement across dial + I/O is testable without
// OS socket backlog flakiness (#20755).
var beforeRoundTripDialHook func(kind, path string, dialTimeout time.Duration)

// fixedDeadlineArm returns a roundTrip deadline-arming hook that anchors one
// absolute deadline when constructed (before roundTrip dials) and pins conn to
// it (#20755). Because callers pass fixedDeadlineArm(d) directly into
// roundTrip, dial + write + read share the single budget d instead of starting
// a fresh full-duration window after dial returns. Used by the session-socket
// callers (flat 3s sessionSyncRoundtripDeadline) and ProbeStatus (caller
// timeout); the control socket passes Manager.armControlIO instead so #8526
// shutdown bounds apply.
func fixedDeadlineArm(d time.Duration) func(net.Conn, int) func() {
	deadline := time.Now().Add(d)
	return func(conn net.Conn, _ int) func() {
		_ = conn.SetDeadline(deadline)
		return nil
	}
}

// roundTrip performs one bounded, peer-authenticated AF_UNIX JSON-line round
// trip against a userspace helper socket (#17312).
//
// It is the single non-test caller of dialTrustedHelperSocket (#9003) and
// boundedResponseReader (#9003/#9322) in pkg/dataplane/userspace. Callers keep
// their own locks and supply their deadline policy via arm (returning an
// optional release hook run before conn.Close).
func roundTrip(
	path, kind string,
	dialTimeout time.Duration,
	arm func(net.Conn, int) func(),
	req ControlRequest,
	preEncoded ...[]byte,
) (ControlResponse, rpcFailure) {
	if path == "" {
		if kind == "control socket" {
			return ControlResponse{}, rpcFailure{
				kind: rpcFailUnsent,
				err: &knownUnsentError{
					msg:   errControlSocketNotConfigured.Error(),
					cause: errControlSocketNotConfigured,
				},
			}
		}
		cause := errSessionSocketNotConfigured
		msg := cause.Error()
		if kind != "session socket" {
			msg = kind + " not configured"
			cause = errors.New(msg)
		}
		return ControlResponse{}, rpcFailure{
			kind: rpcFailUnsent,
			err:  &knownUnsentError{msg: msg, cause: cause},
		}
	}
	if arm == nil {
		return ControlResponse{}, rpcFailure{
			kind: rpcFailUnsent,
			err: &knownUnsentError{
				msg:   errHelperDeadlineNotArmed.Error(),
				cause: errHelperDeadlineNotArmed,
			},
		}
	}

	// Pre-flight serialize + size check (#2744) BEFORE dial so an encode
	// failure or over-cap body never touches the socket and is classified
	// identically as rpcFailUnsent across all four entry points.
	var body []byte
	if len(preEncoded) > 0 && preEncoded[0] != nil {
		body = preEncoded[0]
	} else {
		var err error
		body, err = marshalControlRequest(&req)
		if err != nil {
			return ControlResponse{}, rpcFailure{
				kind: rpcFailUnsent,
				err:  &knownUnsentError{msg: err.Error(), cause: errors.Join(errControlRequestEncode, err)},
			}
		}
	}
	reqType := req.Type
	if len(body) > MaxControlRequestBytes {
		return ControlResponse{}, rpcFailure{
			kind: rpcFailUnsent,
			err: &knownUnsentError{
				msg: fmt.Sprintf(
					"userspace control request %q is %d bytes, exceeding the dataplane "+
						"control-socket limit of %d bytes; this is most often a "+
						"dynamic-address feed with too many prefixes — reduce the feed "+
						"size or split the address book (the dataplane would reject this "+
						"request before applying it)",
					reqType, len(body), MaxControlRequestBytes),
				cause: errControlRequestTooLarge,
			},
		}
	}

	if hook := beforeRoundTripDialHook; hook != nil {
		hook(kind, path, dialTimeout)
	}
	// #9003: SO_PEERCRED before a single byte is written.
	conn, err := dialTrustedHelperSocket(kind, path, dialTimeout)
	if err != nil {
		return ControlResponse{}, rpcFailure{kind: rpcFailDial, err: err}
	}
	defer conn.Close()

	// Arm the caller's deadline policy (guaranteed non-nil by the pre-dial
	// guard above). Deferring release AFTER conn.Close guarantees release runs
	// BEFORE conn.Close (#8526: cutInFlightControlIO never calls SetDeadline
	// on a closed conn).
	if release := arm(conn, len(body)); release != nil {
		defer release()
	}

	// Reuse the pre-flight-serialized body; the Rust receiver frames on a
	// single trailing newline (json.Encoder appends one).
	wire := make([]byte, len(body)+1)
	copy(wire, body)
	wire[len(body)] = '\n'
	if _, err := conn.Write(wire); err != nil {
		return ControlResponse{}, rpcFailure{kind: rpcFailWrite, err: err}
	}

	var resp ControlResponse
	// #9003: byte-bounded as well as deadline-bounded.
	bounded := boundedResponseReader(conn)
	var decodeErr error
	if reqType == "fib_dump" {
		decodeErr = decodeFIBDumpResponse(bounded, &resp)
	} else {
		decodeErr = json.NewDecoder(bufio.NewReader(bounded)).Decode(&resp)
	}
	received := bounded.received > 0
	if decodeErr != nil {
		// #9322: check the response cap FIRST. A truncated body reaches
		// json.Decoder as io.ErrUnexpectedEOF, byte-identical to a helper that
		// died mid-write. FIB additionally drains its framed response so a
		// complete JSON prefix cannot hide over-cap suffix bytes.
		if bounded.truncated {
			return ControlResponse{}, rpcFailure{
				kind:     rpcFailRead,
				readKind: rpcReadCap,
				err:      responseCapError(reqType, decodeErr),
				received: received,
			}
		}
		// #1961 / #18293: bare EOF means the helper closed the socket without
		// completing a response. Keep it untagged so the #9651 wedge detector
		// still counts it as silence, while giving every socket the same hint.
		if errors.Is(decodeErr, io.EOF) || errors.Is(decodeErr, io.ErrUnexpectedEOF) {
			return ControlResponse{}, rpcFailure{
				kind:     rpcFailRead,
				readKind: rpcReadEOF,
				err: fmt.Errorf(
					"%s closed with no response to %q request (EOF); the "+
						"helper rejected it before replying — check the helper log "+
						"for a decode/handler error: %w", kind, reqType, decodeErr),
				received: received,
			}
		}
		// #18293: a read-deadline expiry is silence too, even after a partial
		// prefix.
		if isStatusReadTimeout(decodeErr) {
			return ControlResponse{}, rpcFailure{
				kind:     rpcFailRead,
				readKind: rpcReadTimeout,
				err:      decodeErr,
				received: received,
			}
		}
		return ControlResponse{}, rpcFailure{
			kind:     rpcFailRead,
			readKind: rpcReadOther,
			err:      decodeErr,
			received: received,
		}
	}

	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "unknown helper error"
		}
		return ControlResponse{}, rpcFailure{
			kind:     rpcFailRejected,
			received: received,
			msg:      msg,
			code:     resp.ErrorCode,
			class:    resp.ErrorRetryClass,
		}
	}
	return resp, rpcFailure{kind: rpcFailNone, received: received}
}
