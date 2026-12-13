package grpcapi

import (
	"context"
	"log/slog"

	"github.com/psaab/xpf/pkg/denyaudit"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// isFabricSafeSystemAction reports whether a SystemAction request carries a
// narrowly scoped operation a peer legitimately proxies over the fabric:
// well-formed cross-node failover or the exact persistent-NAT clear action.
//
// Failover rebalances redundancy-group ownership, while clearing persistent NAT
// revokes the cluster's replicated binding state. Both are peer-coordination
// operations within the fabric trust boundary. Every other action — zeroize,
// reboot, halt, power-off, local-only clear-* / cluster-failover-reset verbs,
// and malformed failover suffixes — is denied on the fabric listener. Node-local
// execution via the trusted loopback listener is unaffected.
//
// This is the nested-action choice over a blanket SystemAction exclusion:
// excluding SystemAction entirely would break peer-coordinated failover and NAT
// clear, while admitting only these exact forms keeps node-lifecycle actions
// (zeroize/reboot/...) off the fabric surface.
func isFabricSafeSystemAction(req interface{}) bool {
	sa, ok := req.(*pb.SystemActionRequest)
	if !ok {
		return false
	}
	if sa.GetAction() == "clear-persistent-nat" {
		return true
	}
	_, _, ok = parseProxiedFailoverAction(sa.GetAction())
	return ok
}

// fabricAllowlistUnaryInterceptor fail-closes unary RPCs on the cluster fabric
// listener (#4122): only peer-proxied read/monitor RPCs
// (fabricAllowedUnaryMethods), cross-node failover and persistent-NAT clear
// SystemAction actions (isFabricSafeSystemAction), and the proxied ShowText topic
// (isFabricSafeShowText, #9059) are served; every other method is rejected with
// PermissionDenied before the handler runs. The loopback
// listener does NOT install this interceptor and keeps the full service.
func (s *Server) fabricAllowlistUnaryInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	if fabricAllowedUnaryMethods[info.FullMethod] {
		return handler(ctx, req)
	}
	if info.FullMethod == pb.BpfrxService_SystemAction_FullMethodName && isFabricSafeSystemAction(req) {
		return handler(ctx, req)
	}
	// #9059: same shape as the line above — a multiplexing method admitted by
	// request content rather than by name.
	if info.FullMethod == pb.BpfrxService_ShowText_FullMethodName && isFabricSafeShowText(req) {
		return handler(ctx, req)
	}
	// #9042: network-exposed and attacker-paced. Keyed on the METHOD, which is
	// a bounded set (the allowlist's complement over the service's own method
	// names), so the key space cannot be grown by a caller.
	if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricMethod, info.FullMethod); emit {
		slog.Warn("fabric gRPC listener denied non-allowlisted method",
			"method", info.FullMethod, "suppressed_since_last", suppressed,
			"denials_total", denyaudit.Total(denyaudit.SurfaceFabricMethod))
	} else {
		slog.Debug("fabric gRPC listener denied non-allowlisted method", "method", info.FullMethod)
	}
	return nil, status.Errorf(codes.PermissionDenied, "method %s is not permitted on the cluster fabric listener", info.FullMethod)
}

// fabricAllowlistStreamInterceptor fail-closes streaming RPCs on the fabric
// listener (#4122): only MonitorInterface (fabricAllowedStreamMethods) is
// served; every other stream is rejected with PermissionDenied.
func (s *Server) fabricAllowlistStreamInterceptor(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if fabricAllowedStreamMethods[info.FullMethod] {
		return handler(srv, ss)
	}
	// #9042: as above, on the streaming interceptor.
	if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricStream, info.FullMethod); emit {
		slog.Warn("fabric gRPC listener denied non-allowlisted stream method",
			"method", info.FullMethod, "suppressed_since_last", suppressed,
			"denials_total", denyaudit.Total(denyaudit.SurfaceFabricStream))
	} else {
		slog.Debug("fabric gRPC listener denied non-allowlisted stream method", "method", info.FullMethod)
	}
	return status.Errorf(codes.PermissionDenied, "stream method %s is not permitted on the cluster fabric listener", info.FullMethod)
}
