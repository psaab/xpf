package grpcapi

import (
	"context"
	"log/slog"
	"net"
	"syscall"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/peerclient"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// peerFabricGRPCPort is the port dialPeer probes on the peer's fabric listener.
// A package var ONLY so a test can point dialPeer at a real in-process gRPC
// server on an ephemeral port and drive the probe's error classification
// through the real function — a cell calling the classification helper directly
// would pass against a dialPeer that had stopped consulting it.
var peerFabricGRPCPort = "50051"

// dialPeer establishes a gRPC connection to the cluster peer via the fabric link.
// Tries fab0 first, then fab1 if dual-fabric is configured and fab0 fails.
// Returns the connection or an error if not in cluster mode / all addresses fail.
// The caller context bounds both connection establishment and each liveness probe.
func (s *Server) dialPeer(ctx context.Context) (*grpc.ClientConn, error) {
	conn, _, err := s.dialPeerReached(ctx)
	return conn, err
}

// dialPeerReached is dialPeer that also reports whether ANY fabric address
// accepted a TCP connection (peerclient.ProbeFabricTCP), whatever happened
// after it. #18559's untargeted-failover fallback keys on it: only a dial
// where no address accepted a connection is "never reached the peer"; a peer
// that accepted the connection and then failed the GetStatus probe (an
// Unauthenticated fabric token under clock skew, a probe slower than its 2 s)
// was reached, and its error is reported rather than resigned on.
func (s *Server) dialPeerReached(ctx context.Context) (*grpc.ClientConn, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, status.FromContextError(err).Err()
	}
	if s.fabricPeerAddrFn == nil {
		return nil, false, status.Error(codes.Unavailable, "not in cluster mode")
	}
	peerIPs := s.fabricPeerAddrFn()
	if len(peerIPs) == 0 {
		return nil, false, status.Error(codes.Unavailable, "cluster peer address not available")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, status.FromContextError(err).Err()
	}

	// #4107 / #19491: authenticate every RPC we dial on the peer's fabric
	// listener with the control-link PSK. The unary interceptor stamps each
	// replay-protected mutation with a fresh nonce bound to the target peer
	// node ID and x-peer-forwarded state, and records it in s.fabricMutationReplay
	// before transmit so a reflected packet cannot replay against this node.
	// GetRequestMetadata still rotates tokens with the auth window; a not-yet-
	// keyed node dials tokenless (dual-accept).
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		// #19501 (#5321 residual): align client receive cap with the fabric
		// server's maxSendMsgSize (17 MiB) so a full 10,000-row IPv6 twice-NAT
		// GetSessions page (~4.4 MiB) is not rejected at grpc-go's 4 MiB default
		// while preserving the hard 17 MiB DoS ceiling.
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(FabricPeerMaxRecvMsgSize)),
		grpc.WithPerRPCCredentials(fabricAuthCreds{keyFn: s.fabricAuthKey}),
		grpc.WithUnaryInterceptor(s.fabricAuthUnaryClientInterceptor),
		grpc.WithStreamInterceptor(FabricAuthStreamClientInterceptor),
	}
	vrfDevice := ""
	if s.fabricVRFDeviceFn != nil {
		vrfDevice = s.fabricVRFDeviceFn()
	}
	if vrfDevice != "" {
		dialOpts = append(dialOpts, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			dialer := &net.Dialer{
				Control: func(network, address string, c syscall.RawConn) error {
					var err error
					c.Control(func(fd uintptr) {
						err = unix.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, vrfDevice)
					})
					return err
				},
			}
			return dialer.DialContext(ctx, "tcp", addr)
		}))
	}

	// Try each fabric address; return first successful connection.
	var lastErr error
	// answered is the first status a peer itself returned to the liveness
	// probe (an Unauthenticated fabric token, say). It is returned as is
	// when no address yields a connection, so the caller sees the peer's
	// diagnosis, not a generic Unavailable, and a later address's TCP
	// failure cannot overwrite it (#18559). A probe that merely timed out
	// or never connected is not an answer.
	var answered error
	reached := false
	for _, ip := range peerIPs {
		if err := ctx.Err(); err != nil {
			return nil, reached, status.FromContextError(err).Err()
		}
		// #8597 (muse-004 K29): net.JoinHostPort, not "%s:port". An IPv6
		// fabric literal formatted the old way yields `2001:db8::2:50051`,
		// which grpc.NewClient parses as a bogus host:port — so an IPv6-only
		// fabric never dials its peer and the failure looks like the peer being
		// unreachable. #4909 fixed the identical shape in `pkg/cli/peer.go`,
		// whose comment documents this exact string; this site and the two
		// fabric LISTENER addresses in `daemon_ha_comms_wiring.go` were the
		// rest of that class.
		peerAddr := net.JoinHostPort(ip, peerFabricGRPCPort)
		// #18559: transport reachability first, with the probe both
		// frontends share. An address that refuses or never answers the
		// TCP handshake is transport-absent; one that accepts it has been
		// reached, whatever the authenticated probe below then says.
		if err := peerclient.ProbeFabricTCP(ctx, peerAddr, vrfDevice, peerclient.ProbeFabricTCPTimeout); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, reached, status.FromContextError(ctxErr).Err()
			}
			lastErr = err
			slog.Debug("peer fabric address refused or did not answer TCP, trying next", "addr", peerAddr, "err", err)
			continue
		}
		reached = true
		conn, err := grpc.NewClient(peerAddr, dialOpts...)
		if err != nil {
			lastErr = err
			continue
		}
		// Verify the connection is usable with a short deadline derived from
		// the caller. The caller's earlier deadline wins, so cancellation
		// aborts the probe immediately rather than waiting for 2 seconds.
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		client := pb.NewBpfrxServiceClient(conn)
		_, err = client.GetStatus(probeCtx, &pb.GetStatusRequest{})
		cancel()
		if ctxErr := ctx.Err(); ctxErr != nil {
			conn.Close()
			return nil, reached, status.FromContextError(ctxErr).Err()
		}
		// #8597 (muse-004 K28): a ResourceExhausted answer PROVES the peer is
		// alive and must not be read as a dead connection.
		//
		// `GetStatus` is used here purely as a liveness probe, but on the peer
		// it takes a `sessionWalkLimiter` slot and drives a full v4+v6
		// `SessionCount()` (#5782). A peer already at scan capacity therefore
		// answers ResourceExhausted, and treating that as a failed dial
		// reported a BUSY peer as an UNREACHABLE one — the diagnosis an
		// operator acts on is then "the fabric is down" when the fabric is
		// fine and the peer is loaded.
		//
		// A ResourceExhausted reply is strictly STRONGER evidence of liveness
		// than a success: the connection was accepted, the fabric PSK
		// authenticated, the #4122 allowlist admitted the method, and the
		// handler ran far enough to reach its own limiter. Nothing that far
		// down the path happens on a dead peer.
		//
		// NOT addressed here, deliberately: the probe still COSTS the peer a
		// scan slot when it is not saturated. Removing that means probing with
		// a cheaper RPC, and every cheaper candidate — GetConfigModeStatus
		// included — is absent from `fabricAllowedUnaryMethods`, so it would
		// mean widening a fail-closed security allowlist (#4122) to buy a
		// performance improvement. That trade wants its own decision, not a
		// side effect of this one.
		// #19501: only admission ResourceExhausted proves scan-capacity liveness;
		// a client/transport message-size ResourceExhausted (e.g., an oversized
		// probe reply) must fail the probe and surface the peer's diagnosis while
		// keeping reached=true (#18559).
		if err != nil && IsPeerAdmissionResourceExhausted(err) {
			slog.Debug("peer is alive but at scan capacity; treating as reachable",
				"addr", peerAddr)
			return conn, true, nil
		}
		if err != nil {
			conn.Close()
			lastErr = err
			if st, ok := status.FromError(err); ok && answered == nil {
				switch st.Code() {
				case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
				default:
					answered = status.Errorf(st.Code(), "peer fabric address %s rejected the liveness probe: %s",
						peerAddr, st.Message())
				}
			}
			slog.Debug("peer dial failed, trying next fabric address", "addr", peerAddr, "err", err)
			continue
		}
		return conn, true, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, reached, status.FromContextError(err).Err()
	}
	if answered != nil {
		return nil, reached, answered
	}
	return nil, reached, status.Errorf(codes.Unavailable, "cannot connect to peer on any fabric address: %v", lastErr)
}
