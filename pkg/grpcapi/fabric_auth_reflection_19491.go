package grpcapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/psaab/xpf/pkg/denyaudit"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// #19491 (#16020 residual): defend peer-forwarded fabric mutations against
// sender-reflection replay and unsigned x-peer-forwarded stripping without
// breaking rolling upgrades against pre-#19491 binaries.
//
// Three independent layers cooperate:
//
//  1. Outbound nonce consumption: Server.fabricAuthUnaryClientInterceptor
//     records every replay-protected outbound mutation nonce into the sender's
//     own fabricMutationReplay cache BEFORE transmitting the RPC, using the
//     exact signing window later consumed by fabricAuthCreds. A captured
//     outbound packet reflected back to the originating node is rejected
//     Unauthenticated immediately, even when no cluster node ID is wired.
//
//  2. Signed target-node & hop-marker binding inside FabricNonce: when the
//     dialer knows its peer cluster node ID (Server and CLI in cluster mode),
//     the 32-byte FabricNonce carries an 8-byte domain magic, the 1-byte
//     intended receiver node ID, 1-byte flags (bit 0 = x-peer-forwarded set),
//     and 22 bytes (176 bits) of CSPRNG entropy. Because FabricNonce is already
//     field 11 on ClearSessionsRequest and SystemActionRequest and covered by
//     fabricRequestDigest, the existing v1 HMAC authenticates the target node
//     and hop flag with zero proto or wire-format breakage:
//       - New client -> pre-#19491 server: old server treats FabricNonce as an
//         opaque 32-byte nonce, verifies the identical v1 HMAC, and keys its
//         replay cache by sha256(nonce).
//       - Pre-#19491 client -> new server: untagged nonces pass binding checks
//         during rolling upgrade and remain protected by Layer 1 and Layer 3.
//       - Post-restart cold cache / CLI sender: reflecting a node0->node1
//         mutation back to node0 (with or without x-peer-forwarded) fails
//         Unauthenticated because targetNodeID != localNodeID.
//       - In-transit stripping of x-peer-forwarded toward node1 fails
//         Unauthenticated because fabricNonceFlagForwarded is signed inside
//         FabricNonce.
//
//  3. Structural fabric-listener hop boundary: fabricAuthUnaryInterceptor
//     stamps fabricAuthUnaryContext into the handler context (mirroring
//     #13050's fabricAuthStreamContext). peerForwardedFromContext honors this
//     trusted listener capability, so a unary call admitted by the fabric
//     listener can NEVER re-forward or re-sign back to its peer even if an
//     untagged legacy packet arrives without x-peer-forwarded.

const (
	fabricNonceTargetMagic   = "xpftgt1\x00"
	fabricNonceTargetLen     = sha256.Size
	fabricNonceTargetPrefix  = len(fabricNonceTargetMagic) + 2 // 8 magic + 1 nodeID + 1 flags
	fabricNonceFlagForwarded = 1 << 0
)

// fabricAuthUnaryContextKey marks a unary handler context as admitted by the
// FABRIC listener (#19491), mirroring #13050's fabricAuthStreamContextKey.
// Only fabricAuthUnaryInterceptor sets it — the loopback listener installs no
// fabric-auth interceptor, and a remote caller cannot forge a Go context value.
type fabricAuthUnaryContextKey struct{}

func withFabricAuthUnaryContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, fabricAuthUnaryContextKey{}, true)
}

// fabricAuthUnaryContext reports whether ctx arrived on the fabric listener.
func fabricAuthUnaryContext(ctx context.Context) bool {
	on, _ := ctx.Value(fabricAuthUnaryContextKey{}).(bool)
	return on
}

func fabricMutationNonce(req interface{}) []byte {
	switch r := req.(type) {
	case *pb.ClearSessionsRequest:
		return r.GetFabricNonce()
	case *pb.SystemActionRequest:
		return r.GetFabricNonce()
	default:
		return nil
	}
}

func parseFabricNonceTargetBinding(nonce []byte) (targetNodeID int, flags byte, ok bool) {
	if len(nonce) != fabricNonceTargetLen || string(nonce[:len(fabricNonceTargetMagic)]) != fabricNonceTargetMagic {
		return 0, 0, false
	}
	return int(nonce[len(fabricNonceTargetMagic)]), nonce[len(fabricNonceTargetMagic)+1], true
}

func buildFabricMutationNonce(targetNodeID int, hasTarget, forwarded bool) ([]byte, error) {
	nonce := make([]byte, fabricNonceTargetLen)
	if hasTarget && targetNodeID >= 0 && targetNodeID <= 255 {
		copy(nonce, fabricNonceTargetMagic)
		nonce[len(fabricNonceTargetMagic)] = byte(targetNodeID)
		if forwarded {
			nonce[len(fabricNonceTargetMagic)+1] = fabricNonceFlagForwarded
		}
		if _, err := rand.Read(nonce[fabricNonceTargetPrefix:]); err != nil {
			return nil, err
		}
		return nonce, nil
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

func outgoingPeerForwarded(ctx context.Context) bool {
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		return false
	}
	return len(md.Get(peerForwardedMetadataKey)) > 0
}

func fabricMutationRequestWithBoundNonce(
	ctx context.Context,
	method string,
	req interface{},
	targetNodeFn func() (int, bool),
) (interface{}, []byte, error) {
	if !fabricMutationReplayProtected(method, req) {
		return req, nil, nil
	}
	var targetNodeID int
	var hasTarget bool
	if targetNodeFn != nil {
		targetNodeID, hasTarget = targetNodeFn()
	}
	nonce, err := buildFabricMutationNonce(targetNodeID, hasTarget, outgoingPeerForwarded(ctx))
	if err != nil {
		return nil, nil, err
	}
	switch r := req.(type) {
	case *pb.ClearSessionsRequest:
		if r == nil {
			return nil, nil, errors.New("fabric ClearSessions request is nil")
		}
		cloned := proto.Clone(r).(*pb.ClearSessionsRequest)
		cloned.FabricNonce = nonce
		return cloned, nonce, nil
	case *pb.SystemActionRequest:
		if r == nil {
			return nil, nil, errors.New("fabric SystemAction request is nil")
		}
		cloned := proto.Clone(r).(*pb.SystemActionRequest)
		cloned.FabricNonce = nonce
		return cloned, nonce, nil
	default:
		return nil, nil, errors.New("fabric mutation request does not support a replay nonce")
	}
}

func (s *Server) fabricLocalNodeID() (int, bool) {
	if s.cluster == nil {
		return 0, false
	}
	local := s.cluster.NodeID()
	if local < 0 || local > 255 {
		return 0, false
	}
	return local, true
}

func (s *Server) fabricPeerTargetNodeID() (int, bool) {
	if s.cluster == nil {
		return 0, false
	}
	local := s.cluster.NodeID()
	if s.cluster.PeerAlive() {
		if pid := s.cluster.PeerNodeID(); pid != local && pid >= 0 && pid <= 255 {
			return pid, true
		}
	}
	if local == 0 || local == 1 {
		return 1 - local, true
	}
	return 0, false
}

// verifyFabricMutationBinding verifies any authenticated receiver-node and
// x-peer-forwarded binding carried inside FabricNonce (#19491). It runs after
// HMAC verification and before replay-cache consumption so an attacker who
// reflects or tampers with metadata cannot pollute or burn a genuine peer's
// nonce.
func (s *Server) verifyFabricMutationBinding(ctx context.Context, method string, req interface{}) error {
	targetNodeID, flags, bound := parseFabricNonceTargetBinding(fabricMutationNonce(req))
	if !bound {
		return nil
	}
	if flags&^fabricNonceFlagForwarded != 0 {
		const reason = "mutating request carries unsupported nonce binding flags"
		logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
		return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: mutating request carries unsupported nonce binding flags")
	}
	if localNodeID, ok := s.fabricLocalNodeID(); ok && targetNodeID != localNodeID {
		const reason = "mutating request is bound to a different cluster node"
		logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
		return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: mutating request is bound to a different cluster node")
	}
	wantForwarded := flags&fabricNonceFlagForwarded != 0
	if wantForwarded != readPeerMarkers(ctx).forwarded {
		const reason = "mutating request x-peer-forwarded marker does not match signed nonce"
		logFabricDenial(denyaudit.SurfaceFabricAuth, reason, "fabric gRPC listener rejected call: authentication failed", method, reason)
		return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: mutating request x-peer-forwarded marker does not match signed nonce")
	}
	return nil
}

func fabricAuthUnaryClientInterceptorWithOptions(
	targetNodeFn func() (int, bool),
	replay *fabricMutationReplayCache,
	nowFn func() time.Time,
) grpc.UnaryClientInterceptor {
	return func(
		ctx context.Context,
		method string,
		req, reply interface{},
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		req, nonce, err := fabricMutationRequestWithBoundNonce(ctx, method, req, targetNodeFn)
		if err != nil {
			return err
		}
		digest, err := fabricRequestDigest(req)
		if err != nil {
			return err
		}
		var signTime time.Time
		if replay != nil && len(nonce) > 0 {
			if nowFn != nil {
				signTime = nowFn()
			} else {
				signTime = time.Now()
			}
			window := fabricAuthWindow(signTime)
			if replay.consumeAt(sha256.Sum256(nonce), window, window) == fabricReplayCacheFull {
				return status.Error(codes.ResourceExhausted, "fabric RPC replay cache is full; outbound mutating request refused")
			}
		}
		ctx = withFabricAuthBinding(ctx, method, digest, signTime)
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// NewFabricAuthUnaryClientInterceptor returns a unary client interceptor that
// mirrors FabricAuthUnaryClientInterceptor and additionally binds each
// replay-protected mutation nonce to the intended peer node ID (and outgoing
// x-peer-forwarded state) whenever targetNodeFn returns (nodeID, true).
func NewFabricAuthUnaryClientInterceptor(targetNodeFn func() (int, bool)) grpc.UnaryClientInterceptor {
	return fabricAuthUnaryClientInterceptorWithOptions(targetNodeFn, nil, nil)
}

func (s *Server) fabricAuthUnaryClientInterceptor(
	ctx context.Context,
	method string,
	req, reply interface{},
	cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	opts ...grpc.CallOption,
) error {
	return fabricAuthUnaryClientInterceptorWithOptions(
		s.fabricPeerTargetNodeID,
		&s.fabricMutationReplay,
		s.fabricAuthNow,
	)(ctx, method, req, reply, cc, invoker, opts...)
}
