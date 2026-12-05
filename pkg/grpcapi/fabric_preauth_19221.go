package grpcapi

// fabric_preauth_19221.go — #19221 (#16478 residual): enforce pre-body auth,
// method allowlist, bounded header-list size, bounded receive size, stream cap,
// and body-receive timeout on the network-exposed fabric gRPC listener.
//
// In grpc-go, processUnaryRPC executes recvAndDecompress BEFORE invoking unary
// interceptors (fabricAuthUnaryInterceptor, fabricAllowlistUnaryInterceptor).
// With MaxRecvMsgSize = 16 MiB (only needed on the primary loopback listener
// for Load), MaxConcurrentStreams = 256, default MaxHeaderListSize = 16 MiB,
// and no InTapHandle, any unkeyed host on the fabric segment could open up to
// 28 non-peer connections (#16478) × 256 streams declaring a 16 MiB frame (or
// sending 16 MiB header lists) and stall 1 byte short without END_STREAM —
// causing grpc-go to grant stream WINDOW_UPDATEs and buffer up to ~112 GiB of
// body bytes (or ~14 GiB of header metadata) pre-auth with no receive deadline.
//
// Defense-in-depth layers applied to buildFabricServer():
//  1. Tight fabric-specific transport limits:
//       - fabricMaxHeaderListSize = 16 KiB (down from grpc-go's 16 MiB default;
//         HTTP/2 framer truncates and RST_STREAMs oversized header blocks with
//         FRAME_SIZE_ERROR before operateHeaders builds metadata or calls
//         InTapHandle).
//       - fabricMaxRecvMsgSize = 64 KiB (all 8 allowlisted fabric request
//         protobufs are small filter/action/status messages well under 1 KiB;
//         outbound MaxSendMsgSize stays at maxSendMsgSize = 17 MiB so large peer
//         GetSessions/ShowText responses are unaffected).
//       - fabricMaxConcurrentStreams = 32 (down from 256; legitimate peer
//         dials use short-lived ClientConns with single-digit concurrency).
//  2. Pre-body InTapHandle (fabricInTapHandle): runs on HTTP/2 HEADERS before
//     the stream is registered or any DATA byte is read/buffered. Order:
//       (a) Auth checks that do not require decoding a body:
//           - unkeyed non-GetStatus calls (#10698) -> Unauthenticated
//           - tokenless calls when enforcement is armed, method is not
//             grace-eligible, or rollout grace has expired -> Unauthenticated
//           - syntactically malformed tokens -> Unauthenticated
//           - invalid HMAC tokens for GetStatus and MonitorInterface (whose
//             signed request digest is always fabricAuthEmptyRequestDigest) ->
//             Unauthenticated
//       (b) Method-level allowlist for syntactically valid tokens:
//           - non-allowlisted methods (e.g. Load, Commit, Delete, or
//             non-allowlisted streams) -> PermissionDenied before body
//             buffering (deliberate pre-body ordering tradeoff so forged
//             64-hex tokens cannot force body buffering on disallowed methods).
//  3. Disarmable pre-body receive timeout (fabricBodyReceiveTimeout = 5s):
//     attached in fabricInTapHandle to bound how long a unary RPC or
//     MonitorInterface stream may stall waiting for its initial request body.
//     Disarmed immediately upon entering fabricAuthUnaryInterceptor (after
//     recvAndDecompress completes) or returning from MonitorInterface's first
//     RecvMsg, propagating any already-fired timeout error so a raced timeout
//     cannot consume a mutation replay nonce or run a handler, while keeping
//     long-running legitimate unary handlers (e.g. 46s proxied
//     cluster-failover) and long-lived MonitorInterface streams unaffected.

import (
	"context"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/denyaudit"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// fabricMaxHeaderListSize caps inbound HTTP/2 header-list size on the
// network-exposed fabric listener (#19221). grpc-go's default is 16 MiB, which
// would allow pre-auth header-block buffering in operateHeaders before
// InTapHandle runs (and ~14 GiB across 28 conns × 32 streams). Legitimate
// fabric RPC headers carry standard gRPC pseudo-headers plus at most two
// 64-hex auth tokens and a hop marker (< 1 KiB), so 16 KiB gives >16x headroom.
const fabricMaxHeaderListSize = 16 << 10 // 16 KiB

// fabricMaxRecvMsgSize caps inbound request messages on the network-exposed
// fabric listener (#19221). Every allowlisted fabric request message
// (GetStatus, GetSessions, GetSessionSummary, GetZonePairSummary,
// ClearSessions, SystemAction, ShowText, MonitorInterface) carries only small
// filter/topic/action fields and an optional 32-byte nonce (< 1 KiB); Load is
// never permitted on the fabric listener. Outbound responses keep
// maxSendMsgSize (17 MiB) so large peer session/status responses still succeed.
const fabricMaxRecvMsgSize = 64 << 10 // 64 KiB

// fabricMaxConcurrentStreams bounds concurrent HTTP/2 streams per fabric
// connection (#19221). Legitimate fabric traffic comes from a single cluster
// peer using short-lived ClientConns plus single-digit MonitorInterface
// streams, so 32 gives generous headroom while shrinking per-connection fan-out
// 8x from maxConcurrentStreams (256).
const fabricMaxConcurrentStreams = 32

// fabricBodyReceiveTimeout bounds how long a fabric RPC may stall delivering
// its initial request body before the transport aborts the stream with
// codes.DeadlineExceeded (#19221). Disarmed as soon as the unary request body
// is received (entering fabricAuthUnaryInterceptor) or MonitorInterface reads
// its first request message, so long-running legitimate handlers (such as 46s
// proxied cluster-failover) and long-lived MonitorInterface streams are never
// truncated. A var ONLY so tests can shrink it; production never writes it.
var fabricBodyReceiveTimeout = 5 * time.Second

// fabricMethodAllowedAtTap reports whether fullMethod is in the fabric
// listener's method-level allowlist. Multiplexed methods (SystemAction,
// ShowText) are admitted here and further filtered by decoded request content
// in fabricAllowlistUnaryInterceptor.
func fabricMethodAllowedAtTap(fullMethod string) bool {
	if fabricAllowedUnaryMethods[fullMethod] || fabricAllowedStreamMethods[fullMethod] {
		return true
	}
	return fullMethod == pb.BpfrxService_SystemAction_FullMethodName ||
		fullMethod == pb.BpfrxService_ShowText_FullMethodName
}

// fabricAuthMethodGraceEligible is the single source of truth for which fabric
// methods are eligible for unarmed read-only rollout grace (#11487, #16033,
// #19221). fabricAuthGraceAllowed delegates to this predicate and additionally
// enforces isFabricSafeShowText once the ShowText request body is decoded.
func fabricAuthMethodGraceEligible(fullMethod string) bool {
	switch fullMethod {
	case pb.BpfrxService_GetStatus_FullMethodName,
		pb.BpfrxService_GetSessionSummary_FullMethodName,
		pb.BpfrxService_GetZonePairSummary_FullMethodName,
		pb.BpfrxService_MonitorInterface_FullMethodName,
		pb.BpfrxService_ShowText_FullMethodName:
		return true
	default:
		return false
	}
}

func fabricAuthTokenFromTap(ctx context.Context, info *tap.Info) (string, bool) {
	if tok, ok := fabricAuthTokenFromMetadata(ctx); ok {
		return tok, true
	}
	if info != nil && info.Header != nil {
		vals := info.Header.Get(fabricAuthMetadataKey)
		if len(vals) > 0 && vals[0] != "" {
			return vals[0], true
		}
	}
	return "", false
}

// fabricInTapHandle runs on HTTP/2 HEADERS before grpc-go creates the stream or
// reads any request body bytes (#19221). It runs on the per-connection I/O
// goroutine and performs only fast, non-blocking checks.
func (s *Server) fabricInTapHandle(ctx context.Context, info *tap.Info) (context.Context, error) {
	method := ""
	if info != nil {
		method = info.FullMethodName
	}
	keys := s.fabricAcceptedKeys()
	keyConfigured := len(keys) > 0
	token, present := fabricAuthTokenFromTap(ctx, info)

	if !keyConfigured {
		if method != pb.BpfrxService_GetStatus_FullMethodName {
			const reason = "cluster authentication-key not configured (only GetStatus is served until a PSK is committed)"
			logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
			return nil, status.Errorf(codes.Unauthenticated, "fabric RPC authentication failed: %s", reason)
		}
		return newFabricBodyTimeoutCtx(ctx, fabricBodyReceiveTimeout), nil
	}

	if !present {
		armed := s.fabricPeerAuthSeen.Load() || s.heartbeatPeerAuthSeen()
		remaining, unarmed := s.fabricAuthUnarmedGraceRemaining(true, armed)
		var reason string
		switch {
		case !unarmed:
			reason = "missing auth token (enforced: peer previously authenticated)"
		case !fabricAuthMethodGraceEligible(method):
			reason = "missing auth token (rollout grace is read-only)"
		case remaining == 0:
			reason = "missing auth token (read-only rollout grace expired; peer authentication not armed)"
		}
		if reason != "" {
			logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
			return nil, status.Errorf(codes.Unauthenticated, "fabric RPC authentication failed: %s", reason)
		}
		return newFabricBodyTimeoutCtx(ctx, fabricBodyReceiveTimeout), nil
	}

	// Token is present under a configured PSK: reject malformed tokens before
	// reading any body bytes.
	tokenBytes, decoded := decodeFabricAuthToken(token)
	if !decoded {
		const reason = "invalid auth token"
		logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
		return nil, status.Errorf(codes.Unauthenticated, "fabric RPC authentication failed: %s", reason)
	}

	// For GetStatus (empty protobuf request) and MonitorInterface (stream open
	// token binds the empty request digest), verify the cryptographic HMAC now
	// so forged or wrong-key tokens are rejected before any body bytes arrive.
	if method == pb.BpfrxService_GetStatus_FullMethodName || method == pb.BpfrxService_MonitorInterface_FullMethodName {
		authNow := s.fabricAuthNow()
		tokenOK := false
		for _, k := range keys {
			if _, ok := verifyFabricAuthTokenBytesForDigestAt(k, tokenBytes, method, fabricAuthEmptyRequestDigest[:], authNow); ok {
				tokenOK = true
				break
			}
		}
		if !tokenOK {
			const baseReason = "invalid auth token"
			reason := baseReason + s.noteFabricAuthSkewForDigest(keys, token, time.Now(), method, fabricAuthEmptyRequestDigest[:])
			logFabricDenial(denyaudit.SurfaceFabricAuth, baseReason, "fabric gRPC listener rejected call: authentication failed", method, reason)
			return nil, status.Errorf(codes.Unauthenticated, "fabric RPC authentication failed: %s", reason)
		}
	}

	// Enforce the method-level allowlist before body buffering so non-allowlisted
	// methods (Load, Commit, non-allowlisted streams, etc.) never buffer body
	// bytes even when carrying a syntactically valid token. Use a fixed
	// denyaudit key so attacker-supplied :path values cannot grow the audit
	// bucket map (#9042).
	if !fabricMethodAllowedAtTap(method) {
		logFabricDenial(denyaudit.SurfaceFabricMethod, "pre-body non-allowlisted method",
			"fabric gRPC listener denied non-allowlisted method", method, "not permitted on the cluster fabric listener")
		return nil, status.Errorf(codes.PermissionDenied, "method %s is not permitted on the cluster fabric listener", method)
	}

	return newFabricBodyTimeoutCtx(ctx, fabricBodyReceiveTimeout), nil
}

type fabricBodyTimeoutKey struct{}

// fabricBodyTimeoutCtx enforces a disarmable receive-body timeout on the
// transport stream context without shortening the parent RPC's Deadline() once
// disarmed. If the timer expires before disarm(), Done() closes and Err()
// reports context.DeadlineExceeded so grpc-go's recvBufferReader immediately
// aborts the stalled stream with codes.DeadlineExceeded.
type fabricBodyTimeoutCtx struct {
	parent     context.Context
	done       chan struct{}
	mu         sync.Mutex
	err        error
	timer      *time.Timer
	stopParent func() bool
	disarmed   bool
}

func newFabricBodyTimeoutCtx(parent context.Context, timeout time.Duration) context.Context {
	if parent == nil || parent.Err() != nil || timeout <= 0 {
		return parent
	}
	c := &fabricBodyTimeoutCtx{
		parent: parent,
		done:   make(chan struct{}),
	}
	c.mu.Lock()
	c.stopParent = context.AfterFunc(parent, func() {
		c.finish(parent.Err())
	})
	c.timer = time.AfterFunc(timeout, c.onTimeout)
	c.mu.Unlock()
	return c
}

func (c *fabricBodyTimeoutCtx) Deadline() (time.Time, bool) {
	return c.parent.Deadline()
}

func (c *fabricBodyTimeoutCtx) Done() <-chan struct{} {
	return c.done
}

func (c *fabricBodyTimeoutCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *fabricBodyTimeoutCtx) Value(key any) any {
	if key == (fabricBodyTimeoutKey{}) {
		return c
	}
	return c.parent.Value(key)
}

// disarm stops the pre-body receive timer and returns any error already
// recorded if the timer or parent context fired before disarm ran.
func (c *fabricBodyTimeoutCtx) disarm() error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	if c.disarmed {
		c.mu.Unlock()
		return nil
	}
	c.disarmed = true
	timer := c.timer
	c.timer = nil
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	return nil
}

func (c *fabricBodyTimeoutCtx) onTimeout() {
	c.mu.Lock()
	if c.disarmed || c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = context.DeadlineExceeded
	stopParent := c.stopParent
	c.stopParent = nil
	c.timer = nil
	close(c.done)
	c.mu.Unlock()
	if stopParent != nil {
		stopParent()
	}
}

func (c *fabricBodyTimeoutCtx) finish(err error) {
	if err == nil {
		err = context.Canceled
	}
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.err = err
	timer := c.timer
	c.timer = nil
	c.stopParent = nil
	close(c.done)
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
}

// disarmFabricBodyTimeout disarms any pre-body receive timeout attached by
// fabricInTapHandle and returns any terminal context error (e.g.
// context.DeadlineExceeded) if the timeout or parent cancellation already won
// the race before disarm ran. Safe to call on contexts that were not created
// via fabricInTapHandle (returns nil).
func disarmFabricBodyTimeout(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if c, ok := ctx.Value(fabricBodyTimeoutKey{}).(*fabricBodyTimeoutCtx); ok && c != nil {
		return c.disarm()
	}
	return nil
}
