// Cluster peer dialing for cluster-wide CLI queries. The CLI uses the
// fabric link to reach the other chassis node so that `show ...`
// commands can aggregate state across the pair without requiring the
// operator to log in to both nodes.
package cli

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"syscall"

	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/peerclient"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// fabricAuthKey resolves the #4107 control-link PSK the CLI attaches to peer
// fabric dials. It mirrors grpcapi Server.fabricAuthKey: a test seam wins, then
// the live cluster-manager key, else nil (unkeyed / standalone -> the dial is
// tokenless and the peer's dual-accept grace still admits it).
func (c *CLI) fabricAuthKey() []byte {
	if c.fabricAuthKeyFn != nil {
		return c.fabricAuthKeyFn()
	}
	if c.cluster != nil {
		return c.cluster.ControlLinkAuthKey()
	}
	return nil
}

// peerTargetNodeID resolves the intended receiving cluster node ID for #19491
// signed mutation target binding, mirroring grpcapi.Server.fabricPeerTargetNodeID.
func (c *CLI) peerTargetNodeID() (int, bool) {
	if c.cluster == nil {
		return 0, false
	}
	local := c.cluster.NodeID()
	if c.cluster.PeerAlive() {
		if pid := c.cluster.PeerNodeID(); pid != local && pid >= 0 && pid <= 255 {
			return pid, true
		}
	}
	if local == 0 || local == 1 {
		return 1 - local, true
	}
	return 0, false
}

// peerEndpoint builds the host:port gRPC/dial target for a peer fabric address.
// It uses net.JoinHostPort so an IPv6 fabric literal (e.g. 2001:db8::2) is
// bracketed to [2001:db8::2]:50051; the pre-#4909 fmt.Sprintf("%s:%d") produced
// the unbracketed 2001:db8::2:50051, which grpc.NewClient and the TCP
// reachability probe both parse as a bogus host:port so the IPv6 fabric dial
// silently fails.
func peerEndpoint(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// peerPort returns the peer fabric gRPC port, defaulting to 50051.
func (c *CLI) peerPort() int {
	if c.fabricPeerPort != 0 {
		return c.fabricPeerPort
	}
	return 50051
}

// dialPeer establishes a gRPC connection to the cluster peer, trying fab0
// then fab1 if dual-fabric is configured. Returns nil if not in cluster mode.
func (c *CLI) dialPeer() *grpc.ClientConn {
	conn, _ := c.dialPeerReached()
	return conn
}

// dialPeerReached is dialPeer that also reports whether ANY fabric address
// accepted a TCP connection. The reachability test is
// peerclient.ProbeFabricTCP, the one the gRPC frontend's dialer uses too, so
// both frontends agree on #18559's "never reached the peer" (no address
// accepted a connection) and fall back to the local resign only then.
func (c *CLI) dialPeerReached() (*grpc.ClientConn, bool) {
	return c.dialPeerReachedContext(context.Background())
}

func (c *CLI) dialPeerReachedContext(ctx context.Context) (*grpc.ClientConn, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, false
	}
	if c.fabricPeerAddrFn == nil {
		return nil, false
	}
	peerIPs := c.fabricPeerAddrFn()
	if len(peerIPs) == 0 {
		return nil, false
	}

	vrfDevice := ""
	if c.fabricVRFDeviceFn != nil {
		vrfDevice = c.fabricVRFDeviceFn()
	}
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		// #19501 (#5321 residual): align client receive cap with the fabric
		// server's maxSendMsgSize (17 MiB) so on-box CLI peer queries (which
		// request up to Limit=10000 sessions) do not fail at grpc-go's 4 MiB
		// default while preserving the hard 17 MiB ceiling.
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(grpcapi.FabricPeerMaxRecvMsgSize)),
		// #5324: authenticate every RPC we dial on the peer's fabric listener
		// with the #4107 control-link PSK, mirroring the daemon-side dialer.
		// The unary interceptor stamps each replay-protected mutation with a
		// fresh nonce before binding its method and request arguments into the
		// token, keeping each invocation distinct and all arguments authenticated.
		grpc.WithPerRPCCredentials(grpcapi.NewFabricAuthCreds(c.fabricAuthKey)),
		grpc.WithUnaryInterceptor(grpcapi.NewFabricAuthUnaryClientInterceptor(c.peerTargetNodeID)),
		grpc.WithStreamInterceptor(grpcapi.FabricAuthStreamClientInterceptor),
	}
	if vrfDevice != "" {
		dialOpts = append(dialOpts, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			dialer := &net.Dialer{
				Control: func(network, address string, rc syscall.RawConn) error {
					var err error
					rc.Control(func(fd uintptr) {
						err = unix.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, vrfDevice)
					})
					return err
				},
			}
			return dialer.DialContext(ctx, "tcp", addr)
		}))
	}

	port := c.peerPort()
	reached := false
	for _, ip := range peerIPs {
		if ctx.Err() != nil {
			break
		}
		peerAddr := peerEndpoint(ip, port)
		// Quick TCP probe to verify the address is reachable (the shared
		// #18559 reachability test), bounded by ctx so short confirm/release
		// budgets (#19029) are not stretched by unbounded probes.
		if err := peerclient.ProbeFabricTCP(ctx, peerAddr, vrfDevice, peerclient.ProbeFabricTCPTimeout); err != nil {
			slog.Debug("peer dial failed, trying next fabric address", "addr", peerAddr, "err", err)
			continue
		}
		reached = true
		conn, err := grpc.NewClient(peerAddr, dialOpts...)
		if err != nil {
			continue
		}
		return conn, true
	}
	slog.Warn("failed to dial peer on any fabric address")
	return nil, reached
}

// failoverProxyTimeoutMessage reconciles a CLI-forwarded failover whose
// proxy leg hit a deadline against current RG ownership (#15081) via the
// shared peerclient reconciliation table (#16154): the peer may have
// committed after the proxy gave up, so a bare DeadlineExceeded must
// never reach the operator for this path. It returns
// (message, peerclient.OutcomeCommitted) for a committed transfer,
// (message, peerclient.OutcomeUnknown) for an unknown one, and
// ("", peerclient.OutcomeNone) otherwise (the caller relays the
// original error). The CLI dialer, its RPC deadline construction, and
// its fabric-auth credentials stay in this package; only the pure
// reconciliation is shared.
func (c *CLI) failoverProxyTimeoutMessage(action string, err error) (string, peerclient.Outcome) {
	op, perr := clusterfailover.ParseAction(action)
	if perr != nil {
		return "", peerclient.OutcomeNone
	}
	var view peerclient.Ownership
	if c.cluster != nil {
		view = c.cluster
	}
	return peerclient.Reconcile(view, op, err)
}

// requestPeerSystemAction asks the peer to perform a system-level action
// (reboot, shutdown, etc.) via the fabric gRPC link. When peerSystemActionFn
// is set, the request is satisfied locally without a fabric dial.
func (c *CLI) requestPeerSystemAction(ctx context.Context, action string) (string, error) {
	return c.requestPeerSystemActionWithPersistentNatGeneration(ctx, action, "", 0)
}

// requestPeerSystemActionWithPersistentNatGeneration is
// requestPeerSystemAction plus the durable persistent-NAT clear
// generation fence (#11486): when origin is non-empty it carries
// persistent_nat_{origin,generation} inside the signed SystemActionRequest
// body so the peer records RemoteGenerations[origin]=generation and rejects
// pre-clear lease replays. #14580 moved these out of unsigned gRPC metadata
// (x-peer-persistent-nat-*) into the request body, where the #4107 fabric
// token's request-digest MAC binds them.
func (c *CLI) requestPeerSystemActionWithPersistentNatGeneration(ctx context.Context, action string, origin string, generation uint64) (string, error) {
	msg, err, _, _ := c.requestPeerSystemActionSent(ctx, action, origin, generation)
	return msg, err
}

// requestPeerSystemActionSent is requestPeerSystemActionWithPersistentNatGeneration
// that also reports whether the request reached the peer (#18559 keys its
// local-resign fallback on this) and whether the result was RECONCILED from a
// proxy deadline against this node's cached heartbeat view (#15081/#16432)
// rather than answered by the peer. sent is false only when no fabric address
// accepted a TCP connection (dialPeerReached); once one did, and every time
// the RPC is issued, the request counts as sent whatever error follows. A
// reconciled "committed" is this node's view, not the peer's answer, and
// #18559 never resigns on it (review N1).
func (c *CLI) requestPeerSystemActionSent(ctx context.Context, action string, origin string, generation uint64) (msg string, err error, sent, reconciled bool) {
	return c.requestPeerSystemActionWithTargetSent(ctx, action, "", origin, generation, true)
}

// requestPeerSystemActionWithTargetSent is requestPeerSystemActionSent with an
// explicit signed SystemActionRequest.Target (used by #19029 coordinated
// dual-active failover pin/confirm/release) and control over whether a proxy
// deadline is reconciled against the cached heartbeat view. Phase 2 confirm
// and release pass reconcileDeadline=false so a deadline never turns into a
// synthetic OK.
func (c *CLI) requestPeerSystemActionWithTargetSent(ctx context.Context, action, target, origin string, generation uint64, reconcileDeadline bool) (msg string, err error, sent, reconciled bool) {
	ctx = metadata.AppendToOutgoingContext(ctx, "x-peer-forwarded", "1")
	req := &pb.SystemActionRequest{
		Action:                  action,
		Target:                  target,
		PersistentNatOrigin:     origin,
		PersistentNatGeneration: generation,
	}
	if c.peerSystemActionFn != nil {
		msg, err := c.peerSystemActionFn(ctx, req)
		if err != nil {
			if reconcileDeadline {
				if message, outcome := c.failoverProxyTimeoutMessage(action, err); outcome == peerclient.OutcomeCommitted {
					return message, nil, true, true
				} else if outcome == peerclient.OutcomeUnknown {
					return "", status.Error(codes.Unknown, message), true, true
				}
			}
			return "", err, true, false
		}
		return msg, nil, true, false
	}
	conn, reached := c.dialPeerReachedContext(ctx)
	if conn == nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", status.FromContextError(ctxErr).Err(), reached, false
		}
		return "", fmt.Errorf("cluster peer not reachable"), reached, false
	}
	defer conn.Close()

	peerCtx, cancel := context.WithTimeout(ctx, peerclient.TimeoutFor(action))
	defer cancel()
	resp, err := pb.NewBpfrxServiceClient(conn).SystemAction(peerCtx, req)
	if err != nil {
		if status.Code(err) == codes.Unknown {
			// #16432: the proxying node already reconciled this
			// deadline outcome as unknown; relay its verdict (and
			// verify text) verbatim instead of re-reconciling
			// against this node's view, which would downgrade it
			// to a success message.
			return "", err, true, false
		}
		if reconcileDeadline {
			if message, outcome := c.failoverProxyTimeoutMessage(action, err); outcome == peerclient.OutcomeCommitted {
				return message, nil, true, true
			} else if outcome == peerclient.OutcomeUnknown {
				return "", status.Error(codes.Unknown, message), true, true
			}
		}
		return "", err, true, false
	}
	return resp.Message, nil, true, false
}
