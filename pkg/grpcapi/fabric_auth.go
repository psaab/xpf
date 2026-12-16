package grpcapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/denyaudit"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Fabric gRPC listener authentication (#4107 F1).
//
// The #4122 allowlist already fail-closes the network-exposed fabric listener
// to the handful of read/monitor/failover RPCs the cluster peer legitimately
// proxies. But the allowlist alone is an authorization gate, NOT authentication:
// ANY host on the shared control segment could still invoke those RPCs
// (GetSessions, ClearSessions, MonitorInterface, cross-node cluster-failover)
// with no credential — flushing sessions or driving RG ownership from an
// unauthenticated on-segment attacker.
//
// This layer authenticates the caller with the SAME control-link PSK that #4326
// applies to the heartbeat (cluster.Manager.ControlLinkAuthKey, set via
// `set chassis cluster authentication-key <secret>`). The token is a
// time-windowed HMAC bearer credential carried in gRPC metadata; the fabric
// listener verifies it before the allowlist interceptor runs. The loopback
// (127.0.0.1) listener is UNCHANGED — local callers are trusted.
//
// Dual-accept (rolling upgrade / key rollout), mirroring
// cluster.heartbeatAuthDecision — EXCEPT that an unkeyed fabric listener is
// GetStatus-only (#10698):
//   - No local key configured: admit ONLY the GetStatus health probe (the
//     dialPeer() liveness check must keep working on a not-yet-keyed
//     cluster); reject every other method Unauthenticated. An unkeyed cluster
//     stays unkeyed indefinitely — not a rollout grace — so dual-accept-all
//     would leave session-flush and RG-failover open to any on-segment host
//     with no credential. Standalone nodes never start a fabric listener
//     anyway.
//   - Local key + valid token: accept, and record that the peer holds the key.
//   - Local key + present-but-invalid token: reject (Unauthenticated).
//   - Local key + no token + enforcement NOT armed: accept only the
//     non-sensitive read-only fabric RPCs (GetStatus, GetSessionSummary,
//     GetZonePairSummary, MonitorInterface, fabric-safe ShowText) during a
//     five-minute rollout grace starting at the FIRST keying of the current
//     accepted-key set; after expiry, reject them. GetSessions is excluded
//     even during grace (#16033 — full session table). #15262: that
//     first-keyed instant is persisted in node state
//     (cluster/fabric_auth_grace.go) and restored on restart under an
//     unchanged key set, so an xpfd restart does NOT re-open the grace;
//     only a changed key set (a genuinely new key) re-anchors it.
//   - Local key + no token + enforcement armed: reject — a downgrade to
//     tokenless once both nodes are keyed is an attack.
//
// ARMING SOURCE (the #4107 fold): when a key is configured, the downgrade guard
// arms off EITHER a prior valid fabric token OR the heartbeat having
// authenticated the peer (cluster.Manager.HeartbeatPeerAuthSeen). Arming only
// off the fabric token would be LAZY: nothing periodically dials the fabric
// listener, so after a keyed node restarts there is a window — until the peer
// next proxies an on-demand RPC (operator show/clear/failover) — where the
// fabric would grace-accept tokenless non-sensitive read-only calls from any
// on-segment host (GetSessions is never grace-eligible, #16033).
// Heartbeats flow continuously at ~200ms, so arming off the
// heartbeat closes that window to ~one interval. The rolling-upgrade grace is
// preserved for the grace-eligible RPCs: a not-yet-keyed peer is not signing
// heartbeats either, so neither source arms during the transition.
// Independently, an unkeyed listener remains GetStatus-only and never opens
// that grace for other RPCs.
//
// Residual 1 (read-only replay and plaintext): the token is HMAC(PSK, domain ||
// method-length || method || request-digest || window), where window =
// unix_time / fabricAuthWindowSeconds and request-digest is SHA-256 over the
// deterministic protobuf encoding of the request (#10709). Binding the
// canonical gRPC method AND request arguments prevents cross-method and
// changed-argument substitution. #16020 additionally makes verified mutating
// unary calls single-use per receiving Server process: ClearSessions and the
// two fabric-safe SystemAction classes consume the token before the handler
// runs, and a repeat is rejected. #19491 closes the sender-reflection residual:
// outbound mutations are pre-consumed in the sender's replay cache before
// transmit, cluster dialers bind target node ID and x-peer-forwarded inside the
// HMAC-covered FabricNonce, and fabric-listener unary calls carry a trusted
// context marker so they can never re-forward back to the peer. Read-only calls
// and MonitorInterface streams remain replayable inside the window; the cache
// is process-local and is lost on restart (signed target-node binding still
// blocks cross-node reflection after restart). The fabric gRPC transport still has no TLS, so session tuples/NAT/status
// remain plaintext on the control segment; mTLS with per-node certs is the
// deferred stronger posture (#4047 convergence).
// Residual 2 (clock skew): because the token is time-windowed, a wall-clock skew
// between the two nodes larger than the tolerance (window ± 1 = ~60–90s across a
// boundary) makes the peer's token verify against no accepted window, so
// cross-node fabric RPCs fail Unauthenticated until the skew is corrected.
//
// #6708 measured this on the loss userspace cluster — 141s apart,
// NTPSynchronized=no on both nodes, every cross-node RPC dead — so the previous
// wording here ("an accepted tradeoff rather than a bug") was describing a
// hypothetical. What made it expensive was not the rejection but the LABEL: it
// reads as "invalid auth token", identical to a forged token or a PSK mismatch,
// and the operator-visible symptom named sessions ("fw0 has only 1 established
// sessions") while the cause was the clock.
//
// The accept band remains ±1 and deliberately so. It bounds the remaining
// replay horizon for read-only unary and stream calls; the mutating-token
// cache retains entries for this same maximum window horizon. Widening the
// accept band would extend those replay horizons and MUST be paired with a
// matching cache-retention change. What changed in #6708 is diagnosis:
// fabric_auth_skew_6708.go scans a bounded band
// around the local window on the REJECT path and, when the token verifies under
// an accepted key at some other window, reports that offset — an AUTHENTICATED
// measurement, since only a key holder can produce such a token. The rejection
// then names the clock and the remedy, `show chassis cluster status` carries the
// skew, and a forged token or a genuine key mismatch still says nothing about
// clocks. Making fabric RPC skew-INDEPENDENT is a separate design change.

const (
	// fabricAuthMetadataKey is the gRPC metadata header carrying the hex token.
	// Lowercase per the gRPC metadata-key contract.
	fabricAuthMetadataKey = "xpf-fabric-auth"
	// fabricAuthArgsBoundKey carries the #11082 args-bound stream token:
	// HMAC(PSK, window || method || digest(request-args)). The method-only
	// token stays mandatory (connection gate); the handler additionally
	// requires this token to match the ACTUAL request, so a captured
	// stream token cannot be replayed with different arguments in-window.
	fabricAuthArgsBoundKey = "xpf-fabric-auth-args"

	// fabricAuthWindowSeconds is the token validity window. The verifier also
	// accepts the adjacent windows (±1), so a token is honored for up to
	// ~2×window across a clock-skew boundary. Small enough to bound replay,
	// large enough to tolerate NTP skew between cluster nodes.
	fabricAuthWindowSeconds = 30
	// A mutation token is retained through the monotone high-water window
	// required to ensure wall-clock rollback cannot reopen an expired token.
	fabricMutationReplayCacheCapacity = 4096
	// fabricAuthUnarmedGrace bounds tokenless read-only access to the period in
	// which a keyed peer is being rolled out but has not authenticated yet.
	fabricAuthUnarmedGrace = 5 * time.Minute

	// fabricAuthDomain is a domain-separation prefix so a fabric token can never
	// be confused with (or substituted for) the heartbeat HMAC, which signs a
	// different byte layout under the same key.
	fabricAuthDomain = "xpf-fabric-grpc-auth\x00"
)

type fabricReplayCacheResult uint8

const (
	fabricReplayAccepted fabricReplayCacheResult = iota
	fabricReplayDuplicate
	fabricReplayCacheFull
)

// fabricMutationReplayCache makes each verified mutation invocation single-use
// on one receiving Server. Nonce-bearing requests use a hash of the
// authenticated nonce as their identity; legacy requests retain the verified
// token identity. Its high-water auth window never moves backward, and tokens
// older than the accepted skew band stay rejected even if entries are purged.
type fabricMutationReplayCache struct {
	mu sync.Mutex

	// nowFn is a test seam for deterministic wall-clock rollback coverage.
	// Production leaves it nil, so consume samples time.Now under mu.
	nowFn func() time.Time

	seen            map[[sha256.Size]byte]struct{}
	byWindow        map[int64][][sha256.Size]byte
	highWaterWindow int64
	highWaterSet    bool
}

func (c *fabricMutationReplayCache) consume(identity [sha256.Size]byte, tokenWindow int64) fabricReplayCacheResult {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if c.nowFn != nil {
		now = c.nowFn()
	}
	return c.consumeLocked(identity, tokenWindow, fabricAuthWindow(now))
}

func (c *fabricMutationReplayCache) consumeAt(identity [sha256.Size]byte, tokenWindow, currentWindow int64) fabricReplayCacheResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.consumeLocked(identity, tokenWindow, currentWindow)
}

// reset clears all cached replay entries and high-water state under c.mu.
// Used by tests to simulate a daemon restart (cold replay cache) without
// overwriting the struct's mutex value.
func (c *fabricMutationReplayCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = nil
	c.byWindow = nil
	c.highWaterWindow = 0
	c.highWaterSet = false
}

func (c *fabricMutationReplayCache) consumeLocked(identity [sha256.Size]byte, tokenWindow, currentWindow int64) fabricReplayCacheResult {
	if !c.highWaterSet || currentWindow > c.highWaterWindow {
		c.highWaterWindow = currentWindow
		c.highWaterSet = true
	}
	oldestAcceptedWindow := c.highWaterWindow - 1
	for window, keys := range c.byWindow {
		if window >= oldestAcceptedWindow {
			continue
		}
		for _, expired := range keys {
			delete(c.seen, expired)
		}
		delete(c.byWindow, window)
	}

	// A stale-window identity remains rejected even after its entry is removed
	// to free capacity, preserving replay protection across wall-clock rollback.
	if tokenWindow < oldestAcceptedWindow {
		return fabricReplayDuplicate
	}
	if _, exists := c.seen[identity]; exists {
		return fabricReplayDuplicate
	}
	if len(c.seen) >= fabricMutationReplayCacheCapacity {
		return fabricReplayCacheFull
	}
	if c.seen == nil {
		c.seen = make(map[[sha256.Size]byte]struct{})
	}
	if c.byWindow == nil {
		c.byWindow = make(map[int64][][sha256.Size]byte)
	}
	c.seen[identity] = struct{}{}
	c.byWindow[tokenWindow] = append(c.byWindow[tokenWindow], identity)
	return fabricReplayAccepted
}

func decodeFabricAuthToken(tokenHex string) ([sha256.Size]byte, bool) {
	var token [sha256.Size]byte
	if len(tokenHex) != hex.EncodedLen(len(token)) {
		return token, false
	}
	decoded, err := hex.DecodeString(tokenHex)
	if err != nil || len(decoded) != len(token) {
		return token, false
	}
	copy(token[:], decoded)
	return token, true
}

func verifyFabricAuthTokenBytesForDigest(key []byte, got [sha256.Size]byte, method string, reqDigest []byte) (int64, bool) {
	return verifyFabricAuthTokenBytesForDigestAt(key, got, method, reqDigest, time.Now())
}

func verifyFabricAuthTokenBytesForDigestAt(key []byte, got [sha256.Size]byte, method string, reqDigest []byte, now time.Time) (int64, bool) {
	if len(key) == 0 || len(reqDigest) != sha256.Size {
		return 0, false
	}
	currentWindow := fabricAuthWindow(now)
	// Accept the current window plus one on each side (clock skew / boundary).
	for _, w := range []int64{currentWindow, currentWindow - 1, currentWindow + 1} {
		if hmac.Equal(got[:], computeFabricAuthTokenForDigest(key, w, method, reqDigest)) {
			return w, true
		}
	}
	return 0, false
}

// fabricAuthWindow returns the token window index for a wall-clock time.
func fabricAuthWindow(t time.Time) int64 {
	return t.Unix() / fabricAuthWindowSeconds
}

// fabricAuthEmptyRequestDigest is the digest of the empty protobuf encoding.
// Empty request messages marshal to zero bytes, as does a stream's absent
// request body at the time its auth token is minted.
var fabricAuthEmptyRequestDigest = sha256.Sum256(nil)

var fabricAuthDeterministicMarshal = proto.MarshalOptions{Deterministic: true}

// fabricRequestDigest returns SHA-256 over req's deterministic protobuf
// encoding. A nil request is the empty protobuf encoding; any non-protobuf or
// unmarshalable request fails closed rather than receiving an unbound token.
func fabricRequestDigest(req interface{}) ([]byte, error) {
	if req == nil {
		return fabricAuthEmptyRequestDigest[:], nil
	}
	msg, ok := req.(proto.Message)
	if !ok {
		return nil, errors.New("fabric auth request is not a protobuf message")
	}
	wire, err := fabricAuthDeterministicMarshal.Marshal(msg)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(wire)
	return digest[:], nil
}

// computeFabricAuthTokenForDigest returns HMAC-SHA256(key,
// domain || method-length || method || request-digest || window) — the raw
// 32-byte digest for one window. method and reqDigest are REQUIRED inputs
// (#10709, #17158): there is no request-unbound token form. The digest is
// fixed-size SHA-256, so the framing stays unambiguous without another
// length prefix. Callers that legitimately have no request body (streams,
// empty-request RPCs) pass fabricAuthEmptyRequestDigest explicitly.
func computeFabricAuthTokenForDigest(key []byte, window int64, method string, reqDigest []byte) []byte {
	if len(reqDigest) != sha256.Size {
		return nil
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(fabricAuthDomain))
	// Length-prefix the method so the signed message has one canonical,
	// unambiguous framing before the request digest and window integer.
	var ml [8]byte
	methodBytes := []byte(method)
	binary.LittleEndian.PutUint64(ml[:], uint64(len(methodBytes)))
	mac.Write(ml[:])
	mac.Write(methodBytes)
	mac.Write(reqDigest)
	var wb [8]byte
	binary.LittleEndian.PutUint64(wb[:], uint64(window))
	mac.Write(wb[:])
	return mac.Sum(nil)
}

// fabricAuthTokenHex returns the hex-encoded current-window token for a key,
// bound to method and the empty request body. It exists for empty-request and
// isolated skew fixtures; production unary callers use
// fabricAuthTokenHexForDigest. method is required (#17158): the pre-fix
// optional-method form minted a token bound to no method and no request.
// A missing key still sends no token during rollout.
func fabricAuthTokenHex(key []byte, t time.Time, method string) string {
	if len(key) == 0 {
		return ""
	}
	return fabricAuthTokenHexForDigest(key, t, method, fabricAuthEmptyRequestDigest[:])
}

func fabricAuthTokenHexForDigest(key []byte, t time.Time, method string, reqDigest []byte) string {
	if len(key) == 0 || len(reqDigest) != sha256.Size {
		return ""
	}
	return hex.EncodeToString(computeFabricAuthTokenForDigest(key, fabricAuthWindow(t), method, reqDigest))
}

// verifyFabricAuthToken reports whether tokenHex is a valid token for key in
// the current or an adjacent window, bound to method and the empty request.
// Production unary calls use verifyFabricAuthTokenForDigest. method is
// required (#17158). The digest comparison is constant-time (hmac.Equal).
func verifyFabricAuthToken(key []byte, tokenHex string, method string) bool {
	return verifyFabricAuthTokenForDigest(key, tokenHex, method, fabricAuthEmptyRequestDigest[:])
}

func verifyFabricAuthTokenForDigest(key []byte, tokenHex string, method string, reqDigest []byte) bool {
	if len(key) == 0 || len(reqDigest) != sha256.Size {
		return false
	}
	got, ok := decodeFabricAuthToken(tokenHex)
	if !ok {
		return false
	}
	_, ok = verifyFabricAuthTokenBytesForDigest(key, got, method, reqDigest)
	return ok
}

// fabricAuthTokenFromMetadata extracts the token header from an inbound context.
// present is false when the caller sent no token (a not-yet-keyed peer).
func fabricAuthTokenFromMetadata(ctx context.Context) (token string, present bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", false
	}
	vals := md.Get(fabricAuthMetadataKey)
	if len(vals) == 0 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// fabricStreamReauthInterval is how often an open fabric stream re-verifies
// its credentials against the CURRENT accepted-key set (#16031). A var, not
// a const, ONLY so a test can shorten it; production never writes it. Five
// seconds mirrors the primary listener's #9051 stream re-auth tick: removing
// the PSK entirely ends a fabric stream within one tick, while a rotation
// (old key still accepted, #6630) never interrupts it.
var fabricStreamReauthInterval = 5 * time.Second

// fabricStreamMintWindowKey carries the token window a fabric stream's
// connection token was minted in, captured at stream open (#16031 fold).
// The token itself is immutable metadata for the life of the stream and
// its window is only ~30s, so a recheck that re-verified CURRENT-window
// validity would kill every healthy stream within 30–90s even with an
// unchanged PSK. What continuous re-auth must ask instead is the
// key-epoch question: does a CURRENTLY accepted key still verify this
// token at its MINT window — i.e. is the minting key still in the
// accepted set (any window)?
type fabricStreamMintWindowKey struct{}

func withFabricStreamMintWindow(ctx context.Context, window int64) context.Context {
	return context.WithValue(ctx, fabricStreamMintWindowKey{}, window)
}

func fabricStreamMintWindow(ctx context.Context) (int64, bool) {
	w, ok := ctx.Value(fabricStreamMintWindowKey{}).(int64)
	return w, ok
}

// captureFabricStreamMintWindow finds the window the stream's connection
// token was minted in by testing the windows the open-time verifier
// accepts (current ±1) against every accepted key. ok is false for a
// tokenless stream (rollout grace) or when no accepted key verifies the
// token at any of those windows — neither has a mint window to carry.
func captureFabricStreamMintWindow(keys [][]byte, token, method string) (int64, bool) {
	got, err := hex.DecodeString(token)
	if err != nil || len(got) != sha256.Size {
		return 0, false
	}
	now := fabricAuthWindow(time.Now())
	for _, w := range []int64{now, now - 1, now + 1} {
		for _, k := range keys {
			if hmac.Equal(got, computeFabricAuthTokenForDigest(k, w, method, fabricAuthEmptyRequestDigest[:])) {
				return w, true
			}
		}
	}
	return 0, false
}

// fabricStreamRecheck re-authenticates an open fabric stream (#16031):
// the minting key of the stream's connection token must still be in the
// live accepted-key set. With the mint window captured at open, that is
// an exact recomputation per accepted key — window expiry of the
// immutable token is irrelevant, so an unchanged PSK (or a rotation
// still accepting the minting key, #6630) never interrupts the stream,
// while key removal (empty accepted set) or full revocation (minting
// key no longer accepted) fails within one tick. The args-bound token
// was minted by the same key at the same instant and verified against
// the request at open, so its epoch stands or falls with this check.
// Tokenless streams (rollout grace) and streams whose mint window could
// not be captured fall back to the full open-time decision, whose
// tokenless arms are not window-based. The returned error is
// Unauthenticated so the client learns it was decommissioned, not
// merely disconnected.
func (s *Server) fabricStreamRecheck(ctx context.Context, method string) error {
	token, present := fabricAuthTokenFromMetadata(ctx)
	window, captured := fabricStreamMintWindow(ctx)
	if present && captured {
		got, err := hex.DecodeString(token)
		if err != nil || len(got) != sha256.Size {
			return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: stream token is malformed")
		}
		for _, k := range s.fabricAcceptedKeys() {
			if hmac.Equal(got, computeFabricAuthTokenForDigest(k, window, method, fabricAuthEmptyRequestDigest[:])) {
				return nil
			}
		}
		return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: stream signing key is no longer accepted")
	}
	return s.checkFabricAuth(ctx, method)
}

// reauthFabricStream runs handler with a context cancelled as soon as
// fabricStreamRecheck fails (#16031), mirroring authorizeStreamContinuously
// (#9051) on the primary listener. The fabric interceptor chain has no
// #9051 counterpart: a key REMOVAL mid-stream otherwise leaves a fabric
// stream (counters/statistics) running until the client disconnects or
// xpfd restarts. ss already carries the #13050 fabric marker; this wrapper
// only re-parents its context so the watcher can cancel it. When
// revocation and a handler error are co-present the revocation wins,
// because the watcher records it before cancelling (#9903 F-128 ordering,
// same as the primary).
func (s *Server) reauthFabricStream(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx, cancel := context.WithCancel(ss.Context())
	defer cancel()

	revoked := make(chan error, 1)
	done := make(chan struct{})
	defer close(done)

	interval := fabricStreamReauthInterval
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if err := s.fabricStreamRecheck(ss.Context(), info.FullMethod); err != nil {
					slog.Warn("fabric stream terminated: the peer credential is no longer accepted (#16031)",
						"method", info.FullMethod, "reason", err.Error())
					revoked <- err
					cancel()
					return
				}
			}
		}
	}()

	herr := handler(srv, fabricAuthServerStream{ServerStream: ss, ctx: ctx})
	select {
	case err := <-revoked:
		return err
	default:
	}
	return herr
}

// fabricAuthArgsTokenFromMetadata extracts the args-bound stream token, if
// the peer sent one (new clients always do; old clients predate it).
func fabricAuthArgsTokenFromMetadata(ctx context.Context) (token string, present bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", false
	}
	vals := md.Get(fabricAuthArgsBoundKey)
	if len(vals) == 0 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// verifyFabricStreamArgsToken verifies an args-bound stream token against the
// actual request arguments across all accepted keys (rotation-safe, #6630).
func verifyFabricStreamArgsToken(keys [][]byte, token, method string, req interface{}) bool {
	digest, err := fabricRequestDigest(req)
	if err != nil {
		return false
	}
	for _, k := range keys {
		if verifyFabricAuthTokenForDigest(k, token, method, digest) {
			return true
		}
	}
	return false
}

// fabricAuthGraceAllowed limits the keyed-node rollout grace to read-only
// fabric RPCs. The default is deliberately false so a newly admitted method
// cannot inherit tokenless grace accidentally. All accepted SystemAction
// verbs and ClearSessions mutate cluster state and are excluded.
//
// #16033: GetSessions is deliberately NOT in this set. It returns the full
// session table (complete 5-tuples, NAT bindings and counters), unlike the
// summaries and MonitorInterface which expose only counts/statistics. In a
// peer-down / replacement / rollout window the grace lasts up to five
// minutes per anchor event, so admitting GetSessions would expose the full
// table to any on-segment host with no token at all. A not-yet-keyed peer
// that needs session data must wait until it can present a valid token;
// GetStatus/GetSessionSummary/GetZonePairSummary/MonitorInterface and the
// fabric-safe ShowText topic remain grace-eligible for rollout liveness.
func fabricAuthGraceAllowed(method string, req interface{}) bool {
	if !fabricAuthMethodGraceEligible(method) {
		return false
	}
	if method == pb.BpfrxService_ShowText_FullMethodName {
		return isFabricSafeShowText(req)
	}
	return true
}

// fabricAuthDecision applies the #4107 dual-accept policy for one inbound fabric
// RPC and returns whether to accept it (and, when rejected, a short reason for
// logging — never the token or key). It mirrors cluster.heartbeatAuthDecision so
// the two control surfaces share one auth posture.
//
//	keyConfigured — the local ControlLinkAuthKey is set (we can verify).
//	present       — the caller sent an auth token.
//	tokenOK       — the token verified (only meaningful when present).
//	enforceArmed  — the downgrade-guard is armed: the peer has proven it holds
//	                the key, via EITHER a prior valid fabric token OR an
//	                authenticated heartbeat (see checkFabricAuth). Once armed, a
//	                subsequent tokenless call is a downgrade attack, not a
//	                rollout gap.
//
// #10698: checkFabricAuthRequest first restricts the unkeyed listener to
// GetStatus. With a key configured, it also applies fabricAuthGraceAllowed so
// only read-only methods receive unarmed, tokenless rollout grace. This
// method-independent helper continues to mirror cluster.heartbeatAuthDecision.
func fabricAuthDecision(keyConfigured, present, tokenOK, enforceArmed bool) (bool, string) {
	if !keyConfigured {
		return true, ""
	}
	if present {
		if !tokenOK {
			return false, "invalid auth token"
		}
		return true, ""
	}
	if enforceArmed {
		return false, "missing auth token (enforced: peer previously authenticated)"
	}
	return true, ""
}

// fabricAuthKey returns the control-link PSK the fabric listener SIGNS with,
// or nil when none is configured. fabricAuthKeyFn is a test seam; production
// reads the live key from the cluster manager (nil when standalone).
//
// Signing only. Verification goes through fabricAcceptedKeys, which is a
// SUPERSET during a rotation (#6630) — see there.
func (s *Server) fabricAuthKey() []byte {
	if s.fabricAuthKeyFn != nil {
		return s.fabricAuthKeyFn()
	}
	if s.cluster != nil {
		return s.cluster.ControlLinkAuthKey()
	}
	return nil
}

// fabricAcceptedKeys returns every key an inbound fabric token may be verified
// against (#6630): the signing key, plus the additional rotation key while a
// rotation window is open.
//
// The fabric listener widens with the heartbeat, not after it. Both surfaces
// key off the SAME PSK and both are consulted during a failover, so leaving
// one narrow would turn a rotation from "no outage" into "no outage on the
// heartbeat, `Unauthenticated` on every peer-proxied RPC" — a partial fix that
// looks like a whole one right up to the moment an operator needs a
// cross-node RPC mid-rotation.
//
// The test seam is honoured: a test that pins fabricAuthKeyFn gets exactly
// that one key and no widening, so the #4107 fixtures keep meaning what they
// meant.
func (s *Server) fabricAcceptedKeys() [][]byte {
	if s.fabricAuthKeyFn != nil {
		if k := s.fabricAuthKeyFn(); len(k) > 0 {
			return [][]byte{k}
		}
		return nil
	}
	if s.cluster != nil {
		return s.cluster.ControlLinkAcceptedKeys()
	}
	return nil
}

// heartbeatPeerAuthSeen reports whether the cluster heartbeat receiver has
// accepted a valid authenticated heartbeat from the peer — the FAST arming
// signal for the fabric downgrade-guard. Heartbeats flow continuously (~200ms),
// so this arms within one interval of a keyed peer coming up, whereas the
// fabric's own sticky flag arms only when the peer next dials an on-demand RPC
// (operator show/clear/failover) — which may be a long time, leaving a
// post-restart window where the fabric would grace-accept tokenless read-only
// calls.
// heartbeatAuthSeenFn is a test seam; production reads the cluster manager.
func (s *Server) heartbeatPeerAuthSeen() bool {
	if s.heartbeatAuthSeenFn != nil {
		return s.heartbeatAuthSeenFn()
	}
	if s.cluster != nil {
		return s.cluster.HeartbeatPeerAuthSeen()
	}
	return false
}

func (s *Server) fabricAuthNow() time.Time {
	if s.fabricAuthNowFn != nil {
		return s.fabricAuthNowFn()
	}
	return time.Now()
}

// fabricAuthUnarmedGraceRemaining accounts for the rollout window. A cluster
// manager anchors it at the actual key-config transition; direct test seams
// without a manager start on their first auth/alarm observation. Unary and
// stream RPCs share the same timer.
func (s *Server) fabricAuthUnarmedGraceRemaining(keyConfigured, armed bool) (time.Duration, bool) {
	if !keyConfigured || armed {
		s.fabricAuthGraceMu.Lock()
		s.fabricAuthUnarmedSinceSet = false
		s.fabricAuthUnarmedSince = time.Time{}
		s.fabricAuthGraceMu.Unlock()
		return 0, false
	}

	configuredAt := time.Time{}
	if s.cluster != nil && s.fabricAuthKeyFn == nil {
		configuredAt = s.cluster.ControlLinkAuthKeyConfiguredAt()
	}
	now := s.fabricAuthNow()

	s.fabricAuthGraceMu.Lock()
	defer s.fabricAuthGraceMu.Unlock()

	since := configuredAt
	if since.IsZero() {
		if !s.fabricAuthUnarmedSinceSet {
			s.fabricAuthUnarmedSince = now
			s.fabricAuthUnarmedSinceSet = true
		}
		since = s.fabricAuthUnarmedSince
	}
	elapsed := now.Sub(since)
	if elapsed < 0 {
		elapsed = 0
	}
	remaining := fabricAuthUnarmedGrace - elapsed
	if remaining < 0 {
		remaining = 0
	}
	return remaining, true
}

// fabricAuthUnarmedAlarm exposes the downgrade-guard posture through `show
// system alarms`, including escalation once the tokenless read-only rollout
// grace has expired.
func (s *Server) fabricAuthUnarmedAlarm() string {
	keyConfigured := len(s.fabricAcceptedKeys()) > 0
	armed := s.fabricPeerAuthSeen.Load() || s.heartbeatPeerAuthSeen()
	remaining, unarmed := s.fabricAuthUnarmedGraceRemaining(keyConfigured, armed)
	if !unarmed {
		return ""
	}
	if remaining == 0 {
		return "CRITICAL: fabric authentication remains unarmed; read-only rollout grace expired and tokenless RPCs are denied"
	}
	return "WARNING: fabric authentication is unarmed; tokenless read-only RPCs remain accepted during rollout grace (" +
		remaining.Round(time.Second).String() + " remaining)"
}

// FabricAuthUnarmedAlarm reports the fabric-auth posture for the local CLI.
// The remote ShowText renderer calls the same implementation internally.
func (s *Server) FabricAuthUnarmedAlarm() string {
	return s.fabricAuthUnarmedAlarm()
}

// checkFabricAuth authenticates an empty-request or stream RPC by its metadata
// token. Unary production calls use checkFabricAuthRequest to verify the actual
// protobuf arguments.
func (s *Server) checkFabricAuth(ctx context.Context, method string) error {
	_, _, _, err := s.checkFabricAuthRequest(ctx, method, nil)
	return err
}

// checkFabricAuthRequest authenticates one inbound RPC by its metadata token.
// req is the inbound unary message whose digest is bound into the token; streams
// pass nil because they have no body at auth time. The key is never logged.
// #10698: with no PSK configured only GetStatus is admitted; every other
// method is rejected Unauthenticated (counted under the fabric-auth
// denyaudit surface) until a key is committed.
func (s *Server) checkFabricAuthRequest(ctx context.Context, method string, req interface{}) ([sha256.Size]byte, int64, bool, error) {
	// #6630: verify against every ACCEPTED key so a PSK rotation does not turn
	// every peer-proxied RPC into codes.Unauthenticated for the window between
	// the two nodes' commits. keyConfigured below is the accepted SET being
	// non-empty, for the same reason.
	keys := s.fabricAcceptedKeys()
	token, present := fabricAuthTokenFromMetadata(ctx)
	reqDigest, err := fabricRequestDigest(req)
	if err != nil {
		return [sha256.Size]byte{}, 0, false, status.Error(codes.Unauthenticated, "fabric RPC authentication failed: request arguments cannot be bound")
	}
	var tokenBytes [sha256.Size]byte
	var tokenWindow int64
	tokenOK := false
	if present {
		var tokenDecoded bool
		tokenBytes, tokenDecoded = decodeFabricAuthToken(token)
		if tokenDecoded {
			authNow := s.fabricAuthNow()
			for _, k := range keys {
				if matchedWindow, ok := verifyFabricAuthTokenBytesForDigestAt(k, tokenBytes, method, reqDigest, authNow); ok {
					tokenWindow = matchedWindow
					tokenOK = true
					break
				}
			}
		}
	}
	if tokenOK {
		// Sticky: once the peer proves it holds the key on the fabric channel,
		// a later tokenless call is a downgrade attack, not a rollout gap.
		s.fabricPeerAuthSeen.Store(true)
		// #6708: the clocks agree again — stop reporting a skew and re-arm the
		// one-shot warning for the next episode.
		s.noteFabricAuthOK()
	}
	// #10698: without a PSK this node cannot authenticate ANY caller, so the
	// network-exposed listener admits only the GetStatus health probe and
	// rejects everything else (session recon, ClearSessions,
	// MonitorInterface, cross-node failover) Unauthenticated until
	// `set chassis cluster authentication-key` is committed.
	keyConfigured := len(keys) > 0
	var accept bool
	var reason string
	if !keyConfigured && method != pb.BpfrxService_GetStatus_FullMethodName {
		accept, reason = false, "cluster authentication-key not configured "+
			"(only GetStatus is served until a PSK is committed)"
	} else {
		armed := s.fabricPeerAuthSeen.Load() || s.heartbeatPeerAuthSeen()
		remaining, unarmed := s.fabricAuthUnarmedGraceRemaining(keyConfigured, armed)
		if !present && unarmed && !fabricAuthGraceAllowed(method, req) {
			accept, reason = false, "missing auth token (rollout grace is read-only)"
		} else if !present && unarmed && remaining == 0 {
			accept, reason = false, "missing auth token (read-only rollout grace expired; peer authentication not armed)"
		} else {
			accept, reason = fabricAuthDecision(keyConfigured, present, tokenOK, armed)
		}
	}
	if !accept {
		// #6708: a present-but-invalid token may be a forgery, a wrong PSK, or
		// a peer whose wall clock has drifted past the ±1-window accept band —
		// and those read IDENTICALLY as "invalid auth token". The throttled
		// scan distinguishes them: it only reports a skew when the token
		// verifies under an accepted key at some other window, which only a key
		// holder can produce. A forgery or a genuine key mismatch adds nothing,
		// so a bad-PSK failure is never mislabelled as a clock problem.
		if present && !tokenOK {
			reason += s.noteFabricAuthSkewForDigest(keys, token, time.Now(), method, reqDigest)
		}
		// #9042: the fabric listener is NETWORK-EXPOSED, so this is the
		// worst-positioned of the five sites -- an off-box peer controls the
		// rate. Keyed on the reason rather than a remote address: the address
		// is attacker-supplied and would spread one flood across every bucket.
		if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricAuth, reason); emit {
			slog.Warn("fabric gRPC listener rejected call: authentication failed",
				"method", method, "reason", reason,
				"suppressed_since_last", suppressed,
				"denials_total", denyaudit.Total(denyaudit.SurfaceFabricAuth))
		} else {
			slog.Debug("fabric gRPC listener rejected call: authentication failed",
				"method", method, "reason", reason)
		}
		return [sha256.Size]byte{}, 0, false, status.Errorf(codes.Unauthenticated, "fabric RPC authentication failed: %s", reason)
	}
	return tokenBytes, tokenWindow, tokenOK, nil
}

func logFabricDenial(surface denyaudit.Surface, key, msg, method, reason string) {
	if emit, suppressed := denyaudit.Note(surface, key); emit {
		slog.Warn(msg,
			"method", method, "reason", reason,
			"suppressed_since_last", suppressed,
			"denials_total", denyaudit.Total(surface))
	} else {
		slog.Debug(msg,
			"method", method, "reason", reason)
	}
}

// fabricAuthUnaryInterceptor authenticates unary RPCs on the fabric listener
// with the control-link PSK (#4107). It runs BEFORE the #4122 allowlist
// interceptor, so an unauthenticated caller is rejected before authorization is
// even consulted. The loopback listener does NOT install this interceptor.
func (s *Server) fabricAuthUnaryInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	// #19221: the request body has already arrived and decoded; disarm the
	// pre-body receive timer before running auth/handler so long-running
	// legitimate unary RPCs (e.g. 46s proxied cluster-failover) keep their
	// full RPC deadline. If the timer already fired before disarm ran, abort
	// immediately so a timed-out mutation cannot consume its replay nonce or
	// execute the handler.
	if err := disarmFabricBodyTimeout(ctx); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	token, tokenWindow, tokenOK, err := s.checkFabricAuthRequest(ctx, info.FullMethod, req)
	if err != nil {
		return nil, err
	}
	if tokenOK && fabricMutationReplayProtected(info.FullMethod, req) {
		if err := s.verifyFabricMutationBinding(ctx, info.FullMethod, req); err != nil {
			return nil, err
		}
		switch s.fabricMutationReplay.consume(fabricMutationReplayIdentity(token, req), tokenWindow) {
		case fabricReplayDuplicate:
			const reason = "mutating request token was already used"
			logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", info.FullMethod, reason)
			return nil, status.Error(codes.Unauthenticated, "fabric RPC authentication failed: mutating request token was already used")
		case fabricReplayCacheFull:
			const reason = "fabric RPC replay cache is full; mutating request refused"
			logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", info.FullMethod, reason)
			return nil, status.Error(codes.ResourceExhausted, "fabric RPC replay cache is full; mutating request refused")
		}
	}
	return handler(withFabricAuthUnaryContext(ctx), req)
}

func fabricMutationReplayProtected(method string, req interface{}) bool {
	switch method {
	case pb.BpfrxService_ClearSessions_FullMethodName:
		return true
	case pb.BpfrxService_SystemAction_FullMethodName:
		return isFabricSafeSystemAction(req)
	default:
		return false
	}
}

// fabricMutationReplayIdentity uses the authenticated nonce to distinguish
// distinct invocations of the same mutation. The nonce is already included in
// the HMAC-bound request digest before this key is derived. Requests from old
// clients retain their existing token identity exactly.
func fabricMutationReplayIdentity(token [sha256.Size]byte, req interface{}) [sha256.Size]byte {
	nonce := fabricMutationNonce(req)
	if len(nonce) == 0 {
		return token
	}
	return sha256.Sum256(nonce)
}

// fabricAuthStreamInterceptor authenticates streaming RPCs on the fabric
// listener with the control-link PSK (#4107), before the #4122 allowlist.
// Stream messages arrive only after the handler starts receiving, so no
// request body exists at auth time: the token binds the method only (the
// documented #10709 stream residual).
func (s *Server) fabricAuthStreamInterceptor(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.checkFabricAuth(ss.Context(), info.FullMethod); err != nil {
		return err
	}
	ctx := withFabricAuthStreamContext(ss.Context())
	// #16031 fold: capture the connection token's mint window while it is
	// still inside the open-time accept band, so the continuous recheck
	// can test accepted-key-set membership at that window instead of
	// re-verifying current-window validity (which the immutable stream
	// token loses within 30–90s even under an unchanged PSK).
	if token, present := fabricAuthTokenFromMetadata(ctx); present {
		if w, ok := captureFabricStreamMintWindow(s.fabricAcceptedKeys(), token, info.FullMethod); ok {
			ctx = withFabricStreamMintWindow(ctx, w)
		}
	} else {
		// #20551: checkFabricAuth only admits a tokenless stream on a keyed
		// server during unarmed read-only rollout grace (#11487/#16033). Stamp
		// an unforgeable server-side marker so MonitorInterface knows this
		// stream was explicitly grace-admitted rather than a legacy armed
		// stream missing its #16031 args-bound token.
		ctx = withFabricAuthStreamGraceContext(ctx)
	}
	// #13050: stamp the fabric-listener marker into the context the handler
	// (and every later interceptor deriving from it, e.g. the #5883
	// peer-marker promotion) observes, so stream handlers that ALSO serve
	// the loopback listener can tell a PSK-authenticated peer stream from a
	// local one.
	//
	// #16031: then run the handler under continuous re-auth — the fabric
	// chain's counterpart to the primary listener's #9051 re-authorization.
	// Key removal mid-stream ends the stream within one tick.
	return s.reauthFabricStream(srv, fabricAuthServerStream{
		ServerStream: ss,
		ctx:          ctx,
	}, info, handler)
}

// fabricAuthStreamContextKey marks a stream context as bound to the FABRIC
// listener (#13050). Only fabricAuthStreamInterceptor sets it — the loopback
// listener installs no fabric-auth interceptor, and a remote client cannot
// forge a Go context value — so its presence is a trusted server-side
// statement about which listener admitted the stream, never a read of an
// attacker-supplied header (#11524 Phase-2 source constraint).
type fabricAuthStreamContextKey struct{}

// withFabricAuthStreamContext stamps the #13050 fabric-listener marker.
func withFabricAuthStreamContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, fabricAuthStreamContextKey{}, true)
}

// fabricAuthStreamContext reports whether ctx carries the #13050
// fabric-listener stream marker. Stream handlers shared by both listeners use
// it to keep fabric-only machinery (the #11082 args-bound verification and
// its unbound-fallback counter) away from local callers, which authenticate
// by loopback peer credentials (#5278) rather than the fabric PSK.
func fabricAuthStreamContext(ctx context.Context) bool {
	on, _ := ctx.Value(fabricAuthStreamContextKey{}).(bool)
	return on
}

// fabricAuthStreamGraceContextKey marks a fabric stream that was explicitly
// admitted without a connection token under unarmed read-only rollout grace
// (#20551). Only fabricAuthStreamInterceptor sets it; it cannot be forged from
// client metadata.
type fabricAuthStreamGraceContextKey struct{}

func withFabricAuthStreamGraceContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, fabricAuthStreamGraceContextKey{}, true)
}

func fabricAuthStreamGraceContext(ctx context.Context) bool {
	on, _ := ctx.Value(fabricAuthStreamGraceContextKey{}).(bool)
	return on
}

// fabricAuthServerStream re-parents a stream's context so the #13050 marker
// reaches the handler. grpc.ServerStream has no Context setter, so the
// standard shape is to embed and override — same as peerMarkerServerStream,
// and the generated server-stream wrapper embeds this in turn, so Send/Recv
// keep delegating to the transport stream.
type fabricAuthServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s fabricAuthServerStream) Context() context.Context { return s.ctx }

// RecvMsg delegates to the underlying stream and disarms the #19221 pre-body
// receive timer as soon as the initial request message arrives, so long-lived
// MonitorInterface streams are not interrupted after open. If the timer already
// fired before disarm ran, surface that context error instead of entering the
// handler.
func (s fabricAuthServerStream) RecvMsg(m any) error {
	err := s.ServerStream.RecvMsg(m)
	if derr := disarmFabricBodyTimeout(s.ctx); err == nil && derr != nil {
		return status.FromContextError(derr).Err()
	}
	return err
}

// fabricAuthMethodContextKey carries the full gRPC method and unary request
// digest from the client interceptor to the per-RPC credentials callback.
// gRPC's uri argument to GetRequestMetadata is only the service audience, not
// the method or body, so neither can be recovered there.
type fabricAuthMethodContextKey struct{}

type fabricAuthContext struct {
	method    string
	reqDigest []byte
	signTime  time.Time
}

func withFabricAuthMethod(ctx context.Context, method string) context.Context {
	binding, _ := ctx.Value(fabricAuthMethodContextKey{}).(fabricAuthContext)
	binding.method = method
	return context.WithValue(ctx, fabricAuthMethodContextKey{}, binding)
}

func withFabricAuthBinding(ctx context.Context, method string, digest []byte, signTime time.Time) context.Context {
	return context.WithValue(ctx, fabricAuthMethodContextKey{}, fabricAuthContext{
		method: method, reqDigest: digest, signTime: signTime,
	})
}

func fabricAuthSignTime(ctx context.Context) time.Time {
	binding, _ := ctx.Value(fabricAuthMethodContextKey{}).(fabricAuthContext)
	if !binding.signTime.IsZero() {
		return binding.signTime
	}
	return time.Now()
}

// WithFabricAuthMethod is a narrow helper for custom fabric clients composing
// credentials manually. Unary requests must also use WithFabricAuthRequest to
// bind their arguments; streams (which have no request at auth time) need only
// the method. Generated clients should install the provided interceptors.
func WithFabricAuthMethod(ctx context.Context, method string) context.Context {
	return withFabricAuthMethod(ctx, method)
}

func fabricAuthMethod(ctx context.Context) string {
	binding, _ := ctx.Value(fabricAuthMethodContextKey{}).(fabricAuthContext)
	return binding.method
}

func withFabricAuthReqDigest(ctx context.Context, digest []byte) context.Context {
	binding, _ := ctx.Value(fabricAuthMethodContextKey{}).(fabricAuthContext)
	binding.reqDigest = digest
	return context.WithValue(ctx, fabricAuthMethodContextKey{}, binding)
}

// WithFabricAuthRequest binds a manual client's credential to req's arguments.
// Compose it with WithFabricAuthMethod. A manual mutation client must put a
// fresh FabricNonce on the request before binding it; generated clients should
// install FabricAuthUnaryClientInterceptor, which does this automatically.
func WithFabricAuthRequest(ctx context.Context, req interface{}) (context.Context, error) {
	digest, err := fabricRequestDigest(req)
	if err != nil {
		return nil, err
	}
	return withFabricAuthReqDigest(ctx, digest), nil
}

func fabricAuthReqDigest(ctx context.Context) []byte {
	binding, _ := ctx.Value(fabricAuthMethodContextKey{}).(fabricAuthContext)
	if binding.reqDigest != nil {
		return binding.reqDigest
	}
	// Streams and manual empty-request calls have no request digest in context.
	return fabricAuthEmptyRequestDigest[:]
}

// FabricAuthUnaryClientInterceptor carries the exact method being invoked —
// and the nonce-bearing request's argument digest — to fabricAuthCreds. Install
// it alongside NewFabricAuthCreds on every fabric client connection. Cluster
// dialers that know their target peer node ID should prefer
// NewFabricAuthUnaryClientInterceptor (or Server.fabricAuthUnaryClientInterceptor)
// so mutations also bind receiver node ID and x-peer-forwarded (#19491).
func FabricAuthUnaryClientInterceptor(
	ctx context.Context,
	method string,
	req, reply interface{},
	cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	opts ...grpc.CallOption,
) error {
	return fabricAuthUnaryClientInterceptorWithOptions(nil, nil, nil)(ctx, method, req, reply, cc, invoker, opts...)
}

// FabricAuthStreamClientInterceptor carries the exact stream method being
// invoked to fabricAuthCreds. A stream has no request body at dial time, so
// the token binds the method only (the documented #10709 stream residual).
// Install it alongside NewFabricAuthCreds on every fabric client connection.
func FabricAuthStreamClientInterceptor(
	ctx context.Context,
	desc *grpc.StreamDesc,
	cc *grpc.ClientConn,
	method string,
	streamer grpc.Streamer,
	opts ...grpc.CallOption,
) (grpc.ClientStream, error) {
	return streamer(withFabricAuthMethod(ctx, method), desc, cc, method, opts...)
}

// fabricAuthCreds is the client-side gRPC per-RPC credential that attaches the
// control-link PSK token bound to the full method being invoked and — for unary
// RPCs — the request arguments. keyFn is read fresh per RPC so the token rotates
// with the window and picks up a live key change. Calls made without one of the
// method-carrying client interceptors deliberately emit no metadata rather than
// falling back to a cross-method replayable token.
type fabricAuthCreds struct {
	keyFn func() []byte
}

func (c fabricAuthCreds) GetRequestMetadata(ctx context.Context, uri ...string) (map[string]string, error) {
	method := fabricAuthMethod(ctx)
	if method == "" || c.keyFn == nil {
		return nil, nil
	}
	token := fabricAuthTokenHexForDigest(c.keyFn(), fabricAuthSignTime(ctx), method, fabricAuthReqDigest(ctx))
	if token == "" {
		return nil, nil
	}
	return map[string]string{fabricAuthMetadataKey: token}, nil
}

func (c fabricAuthCreds) RequireTransportSecurity() bool { return false }

// NewFabricAuthCreds returns the client-side per-RPC credential that attaches
// the #4107 control-link PSK token to every RPC dialed on a peer's fabric
// listener. Pair it with FabricAuthUnaryClientInterceptor and
// FabricAuthStreamClientInterceptor; without those interceptors no token is
// emitted, which is safer than silently reverting to an unbound credential.
func NewFabricAuthCreds(keyFn func() []byte) credentials.PerRPCCredentials {
	return fabricAuthCreds{keyFn: keyFn}
}
