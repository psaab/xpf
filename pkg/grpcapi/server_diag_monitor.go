package grpcapi

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/denyaudit"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/monitoriface"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

var _ monitoriface.RuntimeDataPlane = monitorInterfaceServerDataPlane{}

type monitorInterfaceServerDataPlane struct {
	server *Server
}

func (a monitorInterfaceServerDataPlane) IsLoaded() bool {
	return a.server != nil && a.server.dp != nil && a.server.dp.IsLoaded()
}

func (a monitorInterfaceServerDataPlane) ReadInterfaceCounters(ifindex int) (monitoriface.InterfaceCounters, error) {
	if a.server == nil || a.server.dp == nil {
		return monitoriface.InterfaceCounters{}, fmt.Errorf("dataplane unavailable")
	}
	ctrs, err := a.server.dp.ReadInterfaceCounters(ifindex)
	if err != nil {
		return monitoriface.InterfaceCounters{}, err
	}
	return monitoriface.InterfaceCounters{
		RxPackets: ctrs.RxPackets,
		RxBytes:   ctrs.RxBytes,
		TxPackets: ctrs.TxPackets,
		TxBytes:   ctrs.TxBytes,
	}, nil
}

// InterfaceCountersIncludeUserspace reports whether the published dataplane's
// ReadInterfaceCounters already aggregates userspace helper binding counters
// (#13273, #19373). Resolves through dpProbe() so live indirection wrappers
// preserve capability detection (#2114, #6743).
func (a monitorInterfaceServerDataPlane) InterfaceCountersIncludeUserspace() bool {
	if a.server == nil {
		return false
	}
	_, ok := a.server.dpProbe().(userspaceStatusProvider)
	return ok
}

func (s *Server) monitorInterfaceDataplane() monitoriface.RuntimeDataPlane {
	if s == nil || s.dp == nil {
		return nil
	}
	return monitorInterfaceServerDataPlane{server: s}
}

// monitorInterfaceLimiter bounds concurrent MonitorInterface streams (#9891).
// It aliases the process-wide diagcmd.MonitorInterfaceLimiter so the bound
// holds regardless of how many Server instances serve the RPC. Acquire is
// fail-fast; over-cap streams return codes.ResourceExhausted without creating
// a ticker, a rendering goroutine, or a peer dial. A package var so a test can
// swap in a fresh small-capacity limiter.
//
// The 64 slots bound ACTIVE handlers PLUS in-flight timeout workers
// (goroutine/slot lifetime): a Send that times out TRANSFERS its slot to the
// Send worker, which holds it until Send unblocks. Send unblocks on the
// handler-return stream cancel — grpc-go's WriteStatus (server.go) runs
// finishStream, which cancels the stream context (http2_server.go), which
// releases the flow-control quota wait (flowcontrol.go writeQuota.get) — so
// the worker exits promptly after the handler returns and the slot is freed
// then, NOT held until the client drains. Retained H2 transport (queued DATA
// + trailers + stream state) OUTLIVES the slot: trailers queue behind pending
// DATA (controlbuf.go headerHandler) until the window opens or the connection
// closes, bounded per-connection by MaxConcurrentStreams (256) and the 64KB
// stream windows, not by this 64. Without the transfer a slow-consumer churn
// would free slots at handler return while workers were still parked in
// Send; with it, InFlight accurately reflects handlers + live workers.
var monitorInterfaceLimiter = diagcmd.MonitorInterfaceLimiter

// monitorInterfaceSendTimeout bounds a SINGLE downstream frame write,
// HANDLER-SIDE: the handler goroutine returns within this window of a stuck
// Send. It does NOT bound client observation (grpc-go queues trailers behind
// pending DATA under a flow-control block, so the DeadlineExceeded the handler
// returns is delivered only when the window opens or the connection closes)
// and it does NOT reclaim H2 transport state (queued DATA + trailers + stream
// state stay retained until the client drains or disconnects — see the
// transfer note on monitorInterfaceLimiter). The Send WORKER, however, does
// not linger until drain: the handler return drives WriteStatus, which cancels
// the stream context and unblocks the quota-waiting Send, so the transferred
// slot is freed promptly after the return. Per-write, not elapsed: an
// idle-healthy stream between ticks is untouched and only a peer that has
// stopped draining is cut, the same axis sseWriteDeadline uses for SSE
// (#7632). Matches the 30s slow-reader budget. A package var so a test can
// compress it without a real slow reader.
var monitorInterfaceSendTimeout = 30 * time.Second

// monitorPacketDropSendTimeout bounds each downstream MonitorPacketDrop write.
// Like MonitorInterface, gRPC Send has no socket deadline, so a stuck Send runs
// in a worker and the handler returns on timeout or stream-context cancellation.
// The EventBuffer subscription transfers to that worker until handler teardown
// cancels the transport Send; the worker then closes it, keeping admission
// bounded while allowing the next SSE/gRPC subscriber once the Send exits.
var monitorPacketDropSendTimeout = 30 * time.Second

func sendMonitorPacketDropFrame(
	stream grpc.ServerStreamingServer[pb.MonitorPacketDropResponse],
	resp *pb.MonitorPacketDropResponse,
	release func(),
) (error, bool) {
	ctx := stream.Context()
	select {
	case <-ctx.Done():
		return ctx.Err(), false
	default:
	}

	var transferred atomic.Bool
	done := make(chan error, 1)
	go func() {
		err := stream.Send(resp)
		done <- err
		if transferred.Load() {
			release()
		}
	}()
	timer := time.NewTimer(monitorPacketDropSendTimeout)
	defer timer.Stop()

	select {
	case err := <-done:
		return err, false
	case <-ctx.Done():
		transferred.Store(true)
		select {
		case <-done:
			release()
			return ctx.Err(), false
		default:
			return ctx.Err(), true
		}
	case <-timer.C:
		transferred.Store(true)
		select {
		case <-done:
			// The timeout won the select but Send completed at the boundary.
			// Release here as well as from the worker: Close is idempotent, and
			// the worker may have observed transferred before this Store.
			release()
			return status.Error(codes.DeadlineExceeded, "monitor packet-drop client is not reading; handler severed"), false
		default:
			return status.Error(codes.DeadlineExceeded, "monitor packet-drop client is not reading; handler severed"), true
		}
	}
}

// monitorInterfacePeerIdleTimeout bounds how long the proxy forwarding loop
// waits for the next peer frame. The peer ticks every 1s by construction, so
// 10 missed ticks means it is stalled (wedged handler, wedged transport —
// PSK proves identity, not liveness). Without this a stalled peer parks the
// proxy in Recv indefinitely, holding its slot + connection + goroutine until
// the LOCAL client goes away; 64 such wedges exhaust the budget. With it a
// wedged proxy severs with Unavailable and frees its slot, forcing a stalling
// peer to re-wedge continuously (new RPCs, new dials) instead of holding once.
// A package var so a test can compress it without a real stalled peer.
var monitorInterfacePeerIdleTimeout = 10 * time.Second

// monitorInterfacePeerEstablishTimeout bounds peer-stream ESTABLISHMENT (the
// client.MonitorInterface NewStream call) without lifetime-limiting healthy
// monitoring. NewStream waits for H2 stream quota, which a saturated or wedged
// peer never grants (http2_client.go: the quota wait selects only on quota,
// ctx done, GOAWAY, and conn close — no timer); without this, 64 proxy
// requests can pin the budget in NewStream without ever reaching the Recv
// bound above. The timeout applies ONLY to establishment: a timer cancels the
// establishment context, which is stopped on success, so an established
// stream follows the parent context (client lifetime), not this budget.
// A package var so a test can compress it without a real wedged peer.
var monitorInterfacePeerEstablishTimeout = 10 * time.Second

// sendBoundaryDelay9891 widens the timeout Store-to-drain window for the
// deterministic GPT-1 boundary test (see the seam use in
// sendMonitorInterfaceFrame). Zero in production.
var sendBoundaryDelay9891 time.Duration

// sendMonitorInterfaceFrame sends one frame with a slow-consumer bound. gRPC
// has no socket write deadline, so Send runs in a worker goroutine and the
// handler selects over its completion, the client context, and the per-write
// timeout. The timer is stopped on the fast path so a healthy Send leaves no
// 30s timer behind.
//
// On timeout OR context cancellation the handler severs and the slot
// TRANSFERS to the worker, which releases it when Send unblocks (see the
// limiter note); the caller must NOT release on the transferred path (it
// disarms its defer via the returned flag). The ctx branch must transfer
// for the same reason as the timer branch: the stream context here is the
// reauth-derived context (#9051, authz_stream_reauth_9051.go), whose
// cancellation does NOT cancel the underlying transport Send, so a
// revocation-cancelled slow reader can park the worker indefinitely. If
// the handler released on that path, repeated cycles would admit unbounded
// parked senders beyond the limiter cap (#14150).
//
// Timeout ownership is TERMINAL: once the timer wins, this function never
// returns (nil, false). The boundary race — Send completes exactly as the
// timer fires, so the inner drain finds done ready — must still sever: the
// worker observes the timeout flag and releases, so returning success would
// let the monitoring loop CONTINUE WITHOUT ITS SLOT, and repetition would
// defeat the 64-cap (sync.Once prevents double-release, not premature
// release). Send has completed on that path (nothing parked), so the handler
// releases immediately — safe under the idempotent release even if the worker
// also releases, and leak-free if the worker's Load raced ahead of the Store
// and it never releases. A continuing stream therefore always holds admission.
// The ctx-done boundary mirrors it: if Send already completed, release here
// and report not-transferred; otherwise transfer.
// Worker exit is proven by test: cancel unblocks Send and InFlight drains.
func sendMonitorInterfaceFrame(stream grpc.ServerStreamingServer[pb.MonitorInterfaceResponse], resp *pb.MonitorInterfaceResponse, release func()) (error, bool) {
	ctx := stream.Context()
	select {
	case <-ctx.Done():
		return ctx.Err(), false
	default:
	}
	var timedOut atomic.Bool
	done := make(chan error, 1)
	go func() {
		err := stream.Send(resp)
		done <- err
		if timedOut.Load() {
			release()
		}
	}()
	timer := time.NewTimer(monitorInterfaceSendTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err, false
	case <-ctx.Done():
		timedOut.Store(true)
		select {
		case <-done:
			release()
			return ctx.Err(), false
		default:
			return ctx.Err(), true
		}
	case <-timer.C:
		timedOut.Store(true)
		// Test seam (#9891 GPT-1): widen the Store-to-drain window so the
		// deterministic boundary test can land a Send completion inside it.
		// Zero in production (one branch, timeout path only — the healthy
		// fast path never reaches here).
		if sendBoundaryDelay9891 > 0 {
			time.Sleep(sendBoundaryDelay9891)
		}
		select {
		case err := <-done:
			// Boundary: Send completed concurrently with the timeout. The
			// worker owns (or has taken) the release via the flag, so the
			// slot is not ours to continue with — sever even on success.
			// Release here: Send is done (nothing parked), the worker's
			// own release (if any) is a no-op via sync.Once, and this
			// covers the worker whose Load preceded our Store.
			release()
			if err != nil {
				return err, true
			}
			return status.Error(codes.DeadlineExceeded, "monitor interface client is not reading; handler severed"), true
		default:
		}
		return status.Error(codes.DeadlineExceeded, "monitor interface client is not reading; handler severed"), true
	}
}

// monitorInterfacePeerStream is the Recv half of the peer MonitorInterface
// client stream. The generated client satisfies it; tests supply a fake that
// stalls to prove the idle bound without a live peer.
type monitorInterfacePeerStream interface {
	Recv() (*pb.MonitorInterfaceResponse, error)
}

// recvMonitorInterfaceFrame receives one peer frame with a stall bound. Recv
// runs in a worker goroutine and the proxy selects over its completion, the
// RPC context, and the peer-idle timeout. On timeout the proxy severs with
// Unavailable. Unlike the Send path there is no slot transfer: the proxy's
// deferred conn.Close() tears the peer transport down on return, which
// unblocks a pending Recv promptly, so the worker exits on connection close
// rather than lingering on client behavior.
func recvMonitorInterfaceFrame(peerStream monitorInterfacePeerStream, ctx context.Context) (*pb.MonitorInterfaceResponse, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	type result struct {
		resp *pb.MonitorInterfaceResponse
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := peerStream.Recv()
		done <- result{resp: resp, err: err}
	}()
	timer := time.NewTimer(monitorInterfacePeerIdleTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.resp, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, status.Error(codes.Unavailable, "monitor interface peer stalled; proxy severed")
	}
}

// establishMonitorInterfacePeerStream opens the peer MonitorInterface stream
// with a bounded establishment. newStream is the client.MonitorInterface call;
// tests supply a fake that blocks to prove the bound without a live peer. The
// establishment context derives from ctx and a timer cancels it on expiry —
// the timer is stopped on success, so an established stream follows ctx
// (client lifetime), not the establishment budget: healthy monitoring is never
// lifetime-limited by this bound. On failure the context is already cancelled
// and the returned cancel is nil; on success the caller MUST defer the cancel
// so the peer RPC stops when the proxy returns. A parent-cancelled ctx
// returns ctx.Err(); any other failure (timeout or peer error) returns
// Unavailable, since a hung NewStream must not surface as a client disconnect.
func establishMonitorInterfacePeerStream(ctx context.Context, newStream func(context.Context) (monitorInterfacePeerStream, error)) (monitorInterfacePeerStream, context.Context, context.CancelFunc, error) {
	estCtx, estCancel := context.WithCancel(ctx)
	timer := time.AfterFunc(monitorInterfacePeerEstablishTimeout, estCancel)
	peerStream, err := newStream(estCtx)
	timer.Stop()
	if err != nil {
		estCancel()
		if ctx.Err() != nil {
			return nil, nil, nil, ctx.Err()
		}
		return nil, nil, nil, status.Errorf(codes.Unavailable, "peer monitor establishment failed: %v", err)
	}
	return peerStream, estCtx, estCancel, nil
}

// forwardMonitorInterfaceFrames runs the proxy forwarding loop: each peer
// frame is received under the peer-idle bound and forwarded downstream under
// the per-write send bound. A Recv stall severs with Unavailable and does NOT
// transfer (the proxy's conn.Close unblocks the Recv worker promptly); a Send
// stall severs with DeadlineExceeded and transfers the slot to its worker
// (returned xfer=true, caller must not release). A parent-cancelled ctx
// returns ctx.Err() with no transfer.
func forwardMonitorInterfaceFrames(peerStream monitorInterfacePeerStream, stream grpc.ServerStreamingServer[pb.MonitorInterfaceResponse], ctx context.Context, release func()) (error, bool) {
	for {
		resp, err := recvMonitorInterfaceFrame(peerStream, ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err(), false
			}
			return err, false
		}
		if sendErr, xfer := sendMonitorInterfaceFrame(stream, resp, release); sendErr != nil {
			return sendErr, xfer
		}
	}
}

// MonitorPacketDrop streams packet drop events matching the request filters.
func (s *Server) MonitorPacketDrop(req *pb.MonitorPacketDropRequest, stream grpc.ServerStreamingServer[pb.MonitorPacketDropResponse]) (retErr error) {
	if s.eventBuf == nil {
		return status.Error(codes.Unavailable, "event buffer not available")
	}

	// Validate the request before subscribing (#3382). MonitorPacketDrop
	// streams only LOCAL drops; the CLI applies the same guardrails. An
	// unvalidated filter silently produces an empty stream that looks like
	// "no drops" during incident response, so reject impossible inputs up
	// front with InvalidArgument rather than opening a stream that can never
	// match.

	// node: packet-drop is local-only — it does not proxy to the cluster
	// peer the way MonitorInterface does. Honor an empty/local node and
	// reject any value that designates a different (or "all") node so a
	// client cannot believe a peer filter was applied.
	if !s.isLocalNodeRef(req.Node) {
		return status.Errorf(codes.InvalidArgument,
			"node %q: monitor packet-drop is local-only; run it on the target node", req.Node)
	}

	// count: negative is not "unlimited" (the CLI rejects it); enforce the
	// CLI's 1..8192 cap. 0 remains an explicit "unlimited" sentinel.
	if req.Count < 0 {
		return status.Errorf(codes.InvalidArgument, "count must be >= 0 (0 = unlimited), got %d", req.Count)
	}
	if req.Count > 8192 {
		return status.Errorf(codes.InvalidArgument, "count must be 1..8192 (0 = unlimited), got %d", req.Count)
	}

	// ports: the event records carry 16-bit ports; a value > 65535 can
	// never match and would silently empty the stream.
	if req.SourcePort > 65535 {
		return status.Errorf(codes.InvalidArgument, "source-port must be 0..65535, got %d", req.SourcePort)
	}
	if req.DestinationPort > 65535 {
		return status.Errorf(codes.InvalidArgument, "destination-port must be 0..65535, got %d", req.DestinationPort)
	}

	// protocol: validate against the shared catalog (case-insensitive,
	// named or numeric). A typo like "tpc" can never match. Resolve the
	// request to its protocol NUMBER once so the filter loop can compare
	// numerically — the event record renders rec.Protocol as a NAME for the
	// named set, so a numeric request like "6" must not be string-compared
	// against "TCP" (the accepted-but-never-matches bug).
	var reqProtoNum uint8
	if req.Protocol != "" {
		n, ok := appid.ProtocolNumber(req.Protocol)
		if !ok {
			return status.Errorf(codes.InvalidArgument, "unknown protocol %q", req.Protocol)
		}
		reqProtoNum = n
	}

	// zone / interface: validate against the active configuration so a typo
	// (`trsut`, `ge-0/0/99`) is rejected rather than emitting nothing. The
	// interface filter must MATCH on whichever alias the daemon stored, so
	// resolve the full alias set once and reuse it in the loop.
	var reqIfaceAliases map[string]bool
	if req.FromZone != "" || req.Interface != "" {
		cfg := s.store.ActiveConfig()
		if cfg == nil {
			return status.Error(codes.Unavailable, "no active configuration to validate zone/interface filters")
		}
		if req.FromZone != "" {
			if _, ok := cfg.Security.Zones[req.FromZone]; !ok {
				return status.Errorf(codes.InvalidArgument, "unknown from-zone %q", req.FromZone)
			}
		}
		if req.Interface != "" {
			reqIfaceAliases = interfaceAliasSet(cfg, req.Interface)
			if len(reqIfaceAliases) == 0 {
				return status.Errorf(codes.InvalidArgument, "unknown interface %q", req.Interface)
			}
		}
	}

	// Parse filters.
	var srcNet, dstNet *net.IPNet
	if req.SourcePrefix != "" {
		_, cidr, err := net.ParseCIDR(req.SourcePrefix)
		if err != nil {
			ip := net.ParseIP(req.SourcePrefix)
			if ip == nil {
				return status.Errorf(codes.InvalidArgument, "invalid source-prefix: %s", req.SourcePrefix)
			}
			if ip.To4() != nil {
				cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
			} else {
				cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		}
		srcNet = cidr
	}
	if req.DestinationPrefix != "" {
		_, cidr, err := net.ParseCIDR(req.DestinationPrefix)
		if err != nil {
			ip := net.ParseIP(req.DestinationPrefix)
			if ip == nil {
				return status.Errorf(codes.InvalidArgument, "invalid destination-prefix: %s", req.DestinationPrefix)
			}
			if ip.To4() != nil {
				cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
			} else {
				cidr = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		}
		dstNet = cidr
	}

	count := int(req.Count)
	// #5850: bound concurrent event-stream subscribers. MonitorPacketDrop is a
	// request-created stream on the loopback-but-UNAUTHENTICATED gRPC listener,
	// so it must NOT bypass the admission cap (defaultMaxSubscribers) the way the
	// uncapped Subscribe did. Each live stream adds a buffered channel AND expands
	// the synchronous O(N) per-event fan-out the EventBuffer does for EVERY event,
	// so any local process opening an unbounded number of these streams exhausts
	// memory + event-production CPU (a DoS distinct from #4484 L-2, which capped
	// only the REST SSE surface and wrongly treated gRPC as inherently bounded).
	// TrySubscribe returns nil at the cap; reject with ResourceExhausted,
	// mirroring the REST SSE 503 (pkg/api/sse.go).
	sub := s.eventBuf.TrySubscribe(256)
	if sub == nil {
		return status.Error(codes.ResourceExhausted, "too many concurrent event subscribers")
	}
	var gaps logging.EventGapTracker
	ctx := stream.Context()
	transferred := false
	sendFailed := false
	send := func(line string) error {
		err, xfer := sendMonitorPacketDropFrame(stream, &pb.MonitorPacketDropResponse{Line: line}, sub.Close)
		if xfer {
			transferred = true
		}
		if err != nil {
			sendFailed = true
		}
		return err
	}
	defer func() {
		// A failed write or canceled/re-authenticated stream is terminal. Do
		// not attempt gap summaries over a transport that is already wedged.
		if !transferred && !sendFailed && ctx.Err() == nil {
			if lost := gaps.Finish(sub); lost > 0 {
				if err := send(logging.OverrunLine(lost)); err != nil && retErr == nil {
					retErr = err
				}
			}
			if !transferred && !sendFailed {
				if dropped := sub.Dropped(); dropped > 0 {
					if err := send(fmt.Sprintf("dropped=%d", dropped)); err != nil && retErr == nil {
						retErr = err
					}
				}
			}
		}
		if !transferred {
			sub.Close()
		}
	}()

	if err := send("Starting packet drop:"); err != nil {
		return err
	}

	seen := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case rec := <-sub.C:
			if lost, gap := gaps.Observe(sub, rec); gap {
				if err := send(logging.OverrunLine(lost)); err != nil {
					return err
				}
			}
			if rec.Type != "POLICY_DENY" && rec.Type != "SCREEN_DROP" {
				continue
			}
			// #15227 A43-05 (#2298 residual): a SCREEN record with
			// action=permit is an alarm — the packet forwarded — not a
			// drop. Admitting it here rendered "Dropped by SCREEN:..."
			// for forwarded traffic during the incident this command is
			// used for. Skip it; only real screen drops (deny/reject)
			// and policy denies are packet drops.
			if rec.Type == "SCREEN_DROP" && strings.EqualFold(rec.Action, "permit") {
				continue
			}
			if srcNet != nil {
				host, _, _ := net.SplitHostPort(rec.SrcAddr)
				if host == "" {
					host = rec.SrcAddr
				}
				if ip := net.ParseIP(host); ip == nil || !srcNet.Contains(ip) {
					continue
				}
			}
			if dstNet != nil {
				host, _, _ := net.SplitHostPort(rec.DstAddr)
				if host == "" {
					host = rec.DstAddr
				}
				if ip := net.ParseIP(host); ip == nil || !dstNet.Contains(ip) {
					continue
				}
			}
			if req.SourcePort != 0 {
				_, portStr, _ := net.SplitHostPort(rec.SrcAddr)
				if p, _ := strconv.ParseUint(portStr, 10, 16); p != uint64(req.SourcePort) {
					continue
				}
			}
			if req.DestinationPort != 0 {
				_, portStr, _ := net.SplitHostPort(rec.DstAddr)
				if p, _ := strconv.ParseUint(portStr, 10, 16); p != uint64(req.DestinationPort) {
					continue
				}
			}
			if req.Protocol != "" && rec.ProtocolNum != reqProtoNum {
				// Compare against the numeric protocol the RECORD carries,
				// not a re-parse of the rendered name. Comparing numerically
				// is robust regardless of the name SSOT: even though #3393
				// closed the ProtocolName↔ProtocolNumber round-trip (proto 41
				// "ipv6" now reverses), the raw number (#3382) keeps the match
				// total for named, numeric-only, and any future render-only
				// protocols alike. reqProtoNum is resolved once in validation
				// via appid.ProtocolNumber (correct for the named/numeric
				// REQUEST side).
				continue
			}
			if req.FromZone != "" && rec.InZoneName != req.FromZone {
				continue
			}
			if req.Interface != "" && !reqIfaceAliases[rec.IngressIface] {
				// rec.IngressIface is the single daemon-resolved name; the
				// request may be any accepted alias (config key, Linux
				// form, or Name override). Match against the full alias set
				// so any accepted form matches (#3382 matcher fix).
				continue
			}

			// Format the drop event.
			ts := rec.Time.Format("15:04:05.000000")
			reason := rec.Action
			if rec.ScreenCheck != "" {
				reason = "Dropped by SCREEN:" + rec.ScreenCheck
			} else if rec.Type == "POLICY_DENY" {
				reason = "Dropped by FLOW:Policy deny"
				if rec.PolicyName != "" {
					reason = "Dropped by FLOW:Policy " + rec.PolicyName
				}
			}
			line := fmt.Sprintf("%s %s-->%s;%s,%s,%s",
				ts, rec.SrcAddr, rec.DstAddr,
				strings.ToLower(rec.Protocol),
				rec.IngressIface, reason)

			if err := send(line); err != nil {
				return err
			}
			seen++
			if count > 0 && seen >= count {
				return nil
			}
		}
	}
}

// isLocalNodeRef reports whether a request's node reference designates the
// local node (#3382). An empty string or "local" is always local. In a
// cluster the node's numeric id ("0"/"1") or "nodeN" form for THIS node is
// accepted; a standalone daemon (localID 0) accepts "0" or "node0". Anything
// else — the peer id, "all", "primary" — is not local, so a local-only RPC
// must reject it rather than silently filter local data.
func (s *Server) isLocalNodeRef(node string) bool {
	switch strings.ToLower(strings.TrimSpace(node)) {
	case "", "local":
		return true
	}
	ref := strings.ToLower(strings.TrimSpace(node))
	localID := 0
	if s != nil && s.cluster != nil {
		localID = s.cluster.NodeID()
	}
	return ref == strconv.Itoa(localID) || ref == fmt.Sprintf("node%d", localID)
}

// interfaceAliasSet returns the set of equivalent names for the configured
// interface that `name` designates, or nil if it matches none (#3382). The
// packet-drop filter compares against the SINGLE daemon-resolved ingress name
// (resolveIfName), but the operator may pass any accepted alias — the config
// key ("ge-0/0/1"), its Linux-form rendering ("ge-0-0-1"), an explicit Name
// override, or that Name's Linux form. Returning the full alias set lets both
// validation (len > 0) and the matcher (membership test) accept whichever form
// the daemon happened to store, so a validated interface filter cannot
// accept-but-never-match.
func interfaceAliasSet(cfg *config.Config, name string) map[string]bool {
	if cfg == nil {
		return nil
	}
	for key, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil { // #5886: skip present-but-nil InterfaceConfig
			continue
		}
		aliases := map[string]bool{
			key:                     true,
			config.LinuxIfName(key): true,
		}
		if ifc != nil && ifc.Name != "" {
			aliases[ifc.Name] = true
			aliases[config.LinuxIfName(ifc.Name)] = true
		}
		if aliases[name] {
			return aliases
		}
	}
	return nil
}

// monitorNoPeerMarker is the gRPC metadata key stamped on a MonitorInterface
// request that has already been forwarded to the cluster peer. A request
// carrying it is served LOCALLY and never re-proxied — the strict one-hop
// forwarding bound that closes the #5497 A->B->A recursion. It reuses the
// chassis-forwarding proxy's convention (server_show_cluster_text.go).
const monitorNoPeerMarker = "xpf-no-peer"

// monitorRequestForwardedFromPeer reports whether the inbound MonitorInterface
// request already carries the no-peer hop marker (i.e. the peer forwarded it to
// us). The marker only ever SUPPRESSES a second proxy hop, so a client cannot
// spoof it to reach data it could not otherwise reach — the worst it can do is
// force a would-be proxy to serve locally / report not-found.
func monitorRequestForwardedFromPeer(ctx context.Context) bool {
	// #5883 / #19491: read the unforgeable in-process capability (not the raw
	// header) and honor the fabric-listener stream marker so stripping
	// xpf-no-peer on the wire can never cause a fabric stream to re-proxy.
	return peerMarkersFromContext(ctx).noPeer || fabricAuthStreamContext(ctx)
}

// monitorClusterState is the slice of the cluster manager the MonitorInterface
// proxy decision needs. *cluster.Manager satisfies it; tests supply a fake so
// the #5497 hop-bound / peer-ownership logic is exercised without a live
// cluster or a network dial.
type monitorClusterState interface {
	IsLocalPrimary(rg int) bool
	IsPeerPrimary(rg int) bool
}

func (s *Server) currentMonitorClusterState() monitorClusterState {
	if s.monitorClusterStateFn != nil {
		return s.monitorClusterStateFn()
	}
	if s.cluster != nil {
		return s.cluster
	}
	return nil
}

func monitorRGPrimaryOwner(cl monitorClusterState, rg int) string {
	if cl == nil || rg <= 0 {
		return ""
	}
	local, peer := cl.IsLocalPrimary(rg), cl.IsPeerPrimary(rg)
	switch {
	case local && peer:
		return "both"
	case local:
		return "local"
	case peer:
		return "peer"
	default:
		return "neither"
	}
}

func monitorRGOwnershipChangeNote(displayName, kernelName string, rg int, oldOwner, newOwner string) string {
	return fmt.Sprintf("Note: %s RG%d primary changed %s -> %s (possible failover); this stream remains bound to this node's device %s and does not move to the new peer, so counters may be stale — baseline reset",
		displayName, rg, oldOwner, newOwner, kernelName)
}

func monitorPinnedRethDeviceNote(displayName, kernelName string) string {
	return fmt.Sprintf("Note: %s uses kernel device %s resolved at stream open; this gRPC stream stays pinned to its serving node and cannot follow RG failover, so counters may be stale",
		displayName, kernelName)
}

// monitorProxyAction is the outcome of the MonitorInterface single-interface
// proxy decision.
type monitorProxyAction int

const (
	monitorServeLocal  monitorProxyAction = iota // read counters on this node
	monitorProxyToPeer                           // forward one hop to the peer
	monitorNotFound                              // interface exists on neither side
)

// decideMonitorProxy decides how a single-interface MonitorInterface request is
// handled on a cluster node, enforcing the #5497 invariant that one management
// stream consumes O(1) resources with a strict one-hop forwarding bound.
//
//   - alreadyProxied: the request arrived carrying the no-peer hop marker, i.e.
//     the peer forwarded it to us. It is served locally and NEVER re-proxied — a
//     second hop is the A->B->A recursion that storms
//     connections/streams/goroutines.
//   - existsLocally: the resolved kernel interface exists on this node.
//   - isPeerMember: the interface is a peer node's physical member (its FPC slot
//     maps to the peer, or it is only named in the peer's RG monitors) so it can
//     only be read on the peer.
//   - isReth / rg: a locally-present RETH may be MASTER on the peer. It is
//     proxied ONLY when the peer actually OWNS the RG (peer primary) while this
//     node does not (local not primary). During both-secondary / election /
//     sync-hold / disabled / peer-lost NEITHER node is primary, so it is served
//     locally instead of proxied — the old `!IsLocalPrimary` test proxied in all
//     those states and, absent a hop marker, looped (#5497).
func decideMonitorProxy(alreadyProxied, existsLocally, isPeerMember, isReth bool, rg int, cl monitorClusterState) monitorProxyAction {
	if !existsLocally {
		// Interface is not on this node. Forward to the peer only if it owns
		// the physical member AND we were not already forwarded — otherwise do
		// not bounce it back; report not-found so the loop cannot form.
		if isPeerMember && !alreadyProxied {
			return monitorProxyToPeer
		}
		return monitorNotFound
	}
	if isReth && !alreadyProxied && rg > 0 && cl != nil &&
		!cl.IsLocalPrimary(rg) && cl.IsPeerPrimary(rg) {
		return monitorProxyToPeer
	}
	return monitorServeLocal
}

// MonitorInterface streams pre-formatted interface statistics frames.
func (s *Server) MonitorInterface(req *pb.MonitorInterfaceRequest, stream grpc.ServerStreamingServer[pb.MonitorInterfaceResponse]) error {
	cfg := s.store.ActiveConfig()
	if cfg == nil {
		return status.Error(codes.Unavailable, "no active configuration")
	}

	// #16031 (+ #11524 Phase 2, operator-authorized delete-on-current-
	// evidence): the interceptor verified the method-only token (connection
	// gate). FABRIC streams must ALSO carry an args-bound token matching
	// THESE arguments: a token captured from one stream must not authorize
	// a different interface_name/summary_mode, and a legacy method-only
	// stream is rejected outright — the counted fallback is removed.
	// Current peers always mint the args-bound token (proxyMonitorInterface);
	// only pre-#11082 peers in a rolling-upgrade window used the fallback,
	// and the #11524 record shows both live peers already args-binding
	// with the counter at zero.
	//
	// #13050: FABRIC streams only. This handler is shared by the loopback
	// management listener, whose local CLI callers send no token at all.
	// The marker is stamped server-side by the fabric stream interceptor —
	// never read from client metadata — so a local stream skips the
	// verification entirely and keeps working; loopback callers authenticate
	// by peer credentials (#5278), not the fabric PSK.
	if fabricAuthStreamContext(stream.Context()) {
		tok, present := fabricAuthArgsTokenFromMetadata(stream.Context())
		graceAdmitted := fabricAuthStreamGraceContext(stream.Context())
		switch {
		case graceAdmitted && !present:
			// #20551: unarmed read-only rollout grace admitted this tokenless
			// MonitorInterface stream at fabricAuthStreamInterceptor; honor
			// that decision unless the caller supplied a token (which must
			// still verify below).
		case !present:
			if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricAuth, "stream args-bound token missing"); emit {
				slog.Warn("fabric MonitorInterface rejected call: stream args-bound token missing",
					"suppressed_since_last", suppressed)
			}
			return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: missing stream args-bound token")
		case !verifyFabricStreamArgsToken(s.fabricAcceptedKeys(), tok, pb.BpfrxService_MonitorInterface_FullMethodName, req):
			if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricAuth, "stream args-bound token mismatch"); emit {
				slog.Warn("fabric MonitorInterface rejected call: stream is not bound to these arguments",
					"suppressed_since_last", suppressed)
			}
			return status.Error(codes.Unauthenticated, "fabric RPC authentication failed: stream arguments do not match the token")
		}
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "xpf"
	}

	// resolveToKernel converts a config-level interface name to its kernel name.
	// e.g. "ge-0/0/0" → "ge-0-0-0", "reth0" → physical member's kernel name.
	//
	// This closure captures the OPEN-time cfg deliberately. It feeds the
	// stream-ENTRY decisions below (single-interface resolution for the
	// admission-time NotFound check, the RETH proxy-to-peer dispatch), which
	// are settled once and must not move mid-stream — see
	// monitorSummaryInterfaces for the per-tick path and the reasoning for
	// the split. Single-interface COUNTERS re-resolve per tick via
	// resolveSingleKernel below (#10838), with a baseline reset whenever
	// the device moves.
	resolveToKernel := func(cfgName string) string {
		return monitorResolveToKernel(cfg, cfgName)
	}

	// isRethName returns true if the name is a RETH interface (reth0, reth1, etc).
	isRethName := func(name string) bool {
		return strings.HasPrefix(name, "reth")
	}

	// rethRG returns the redundancy group for a RETH interface, or -1.
	rethRG := func(name string) int {
		parts := strings.SplitN(name, ".", 2)
		if ifc, ok := config.LookupInterface(cfg, parts[0]); ok && ifc.RedundancyGroup > 0 {
			return ifc.RedundancyGroup
		}
		return -1
	}

	// isPeerInterface returns true if the named interface is a cluster peer's
	// physical member. Checks FPC slot → node-id mapping first (ge-7/0/X on
	// node0 belongs to node1), then falls back to RG interface monitors.
	isPeerInterface := func(name string) bool {
		if cfg.Chassis.Cluster == nil {
			return false
		}
		// Check FPC slot: slot 0 → node0, slot 7 → node1.
		if s.cluster != nil {
			slot := config.InterfaceSlot(name)
			if slot >= 0 && config.SlotToNodeID(slot) != s.cluster.NodeID() {
				return true
			}
		}
		base := strings.SplitN(name, ".", 2)[0]
		// Check RG interface monitors.
		for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
			for _, mon := range rg.InterfaceMonitors {
				if strings.SplitN(mon.Interface, ".", 2)[0] == base {
					return true
				}
			}
		}
		return false
	}

	isSingle := req.InterfaceName != ""
	var singleDisplayName, singleKernelName string
	var singleCluster monitorClusterState
	singleRG := -1
	proxyToPeer := false
	if isSingle {
		singleDisplayName = req.InterfaceName
		singleKernelName = monitoriface.ResolvePhysicalParent(resolveToKernel(req.InterfaceName))
		singleRG = rethRG(req.InterfaceName)
		singleCluster = s.currentMonitorClusterState()

		// Decide whether to serve locally, proxy one hop to the peer, or report
		// not-found. A request already forwarded from the peer (no-peer marker)
		// is never re-proxied, and a locally-present RETH is proxied only when
		// the peer actually owns the RG — together these bound the forwarding
		// to a single hop and close the #5497 A->B->A recursion.
		// NotFound returns BEFORE admission below so validation failures cost
		// no subscriber slot; the proxy decision is recorded and acted on only
		// once a slot is held, so a refused subscriber dials no peer.
		_, ifErr := net.InterfaceByName(singleKernelName)
		switch decideMonitorProxy(
			monitorRequestForwardedFromPeer(stream.Context()),
			ifErr == nil,
			isPeerInterface(req.InterfaceName),
			isRethName(req.InterfaceName),
			singleRG,
			singleCluster,
		) {
		case monitorProxyToPeer:
			proxyToPeer = true
		case monitorNotFound:
			return status.Errorf(codes.NotFound, "interface %s not found", req.InterfaceName)
		}
		// monitorServeLocal: fall through and read local counters below.
	}

	// #10838: keep single-interface RETH counters pinned to the kernel device
	// selected before stream-entry proxy dispatch. Re-resolving after that
	// decision could read a newly remote RETH locally. The stream note names
	// the pinned device and warns that its counters may be stale after failover.

	// Admission bound (#9891): fail-fast before the ticker, the rendering
	// state, and any peer dial, so a refused subscriber costs no goroutine,
	// no ticker, and no connection. Held across the proxy forwarding loop as
	// well — it still pins a local goroutine plus a peer connection — while
	// the peer charges its own slot for the rendering half. A Send that times
	// out or whose (reauth-derived) context is cancelled TRANSFERS the slot
	// to its worker (transferred=true disarms this defer); the worker releases
	// when the transport unblocks, so retained workers compete for the same
	// 64 and churn cannot accumulate outside the budget (#14150).
	release, err := monitorInterfaceLimiter.Acquire()
	if err != nil {
		return status.Error(codes.ResourceExhausted, "too many concurrent monitor interface subscribers")
	}
	transferred := false
	defer func() {
		if !transferred {
			release()
		}
	}()
	if proxyToPeer {
		proxyErr, xfer := s.proxyMonitorInterface(req, stream, release)
		if xfer {
			transferred = true
		}
		return proxyErr
	}

	summaryInterfaces := func() ([]string, map[string]string) {
		return s.monitorSummaryInterfaces(cfg)
	}

	startTime := time.Now()
	ctx := stream.Context()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	summaryMode := monitorSummaryModeFromProto(req.GetSummaryMode())

	// Previous snapshots for rate calculation.
	var prevSingle *monitoriface.Snapshot
	var baselineSingle *monitoriface.Snapshot
	singleDeviceNote := ""
	if isSingle && isRethName(singleDisplayName) && singleRG > 0 {
		singleDeviceNote = monitorPinnedRethDeviceNote(singleDisplayName, singleKernelName)
	}
	singlePrimaryOwner := monitorRGPrimaryOwner(singleCluster, singleRG)
	prevAll := make(map[string]*monitoriface.Snapshot)

	// statusReader is the shared, coalescing Status() reader (#5707). Summary
	// mode reads every configured interface each tick and every concurrent stream
	// runs its own ticker, so binding the per-interface, per-stream snapshot read
	// to the raw s.userspaceDataplaneStatus would issue O(interfaces*streams)
	// control-socket queries per tick. The Server-wide cache fans one query out
	// to all callers within a poll window, keeping the load O(1) per tick.
	statusReader := s.monitorStatusReader()
	readSnap := func(name string) *monitoriface.Snapshot {
		snap, err := monitoriface.ReadSnapshot(s.monitorInterfaceDataplane(), statusReader, name)
		if err != nil {
			return nil
		}
		return &snap
	}

	for {
		var buf strings.Builder
		if isSingle {
			if owner := monitorRGPrimaryOwner(s.currentMonitorClusterState(), singleRG); owner != "" && owner != singlePrimaryOwner {
				ownerNote := monitorRGOwnershipChangeNote(singleDisplayName, singleKernelName, singleRG, singlePrimaryOwner, owner)
				if singleDeviceNote == "" {
					singleDeviceNote = ownerNote
				} else {
					singleDeviceNote += "; " + strings.TrimPrefix(ownerNote, "Note: ")
				}
				singlePrimaryOwner = owner
				// The handler stays on this node; it cannot transfer an
				// already-open stream to the new primary. Drop the old owner
				// epoch's rates/deltas and label the frame as potentially stale.
				prevSingle = nil
				baselineSingle = nil
			}
			snap := readSnap(singleKernelName)
			if snap == nil {
				fmt.Fprintf(&buf, "interface %s: not available\n", singleDisplayName)
				if singleDeviceNote != "" {
					fmt.Fprintf(&buf, "  %s\n", singleDeviceNote)
				}
			} else {
				if baselineSingle == nil {
					baselineSingle = snap
				}
				monitoriface.RenderSingleInterface(&buf, hostname, singleDisplayName, singleKernelName, snap, prevSingle, baselineSingle, startTime, singleDeviceNote)
				snapCopy := *snap
				prevSingle = &snapCopy
			}
		} else {
			names, kernelNames := summaryInterfaces()
			snaps := make(map[string]*monitoriface.Snapshot, len(names))
			newPrev := make(map[string]*monitoriface.Snapshot, len(names))
			for _, name := range names {
				snap := readSnap(kernelNames[name])
				if snap == nil {
					continue
				}
				newPrev[name] = snap
				snaps[name] = snap
			}
			monitoriface.RenderTrafficSummary(&buf, hostname, names, kernelNames, snaps, prevAll, summaryMode, startTime)
			prevAll = newPrev
		}

		if sendErr, xfer := sendMonitorInterfaceFrame(stream, &pb.MonitorInterfaceResponse{Frame: buf.String()}, release); sendErr != nil {
			if xfer {
				transferred = true
			}
			return sendErr
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// proxyMonitorInterface forwards a MonitorInterface stream to the cluster peer.
// The caller (MonitorInterface) already holds this node's subscriber slot; the
// peer charges its own for the rendering half. release is that slot: a Send
// that times out transfers it to its worker (returned xfer=true, caller must
// not release). A Recv stall severs with Unavailable and does NOT transfer —
// the deferred conn.Close() unblocks the Recv worker promptly, so the slot is
// freed on return and the worker exits on connection close. Establishment
// (NewStream) is bounded separately from the per-frame Recv bound so a peer
// that never grants stream quota cannot pin the slot without reaching the
// forwarding loop; the bound does not lifetime-limit the established stream.
func (s *Server) proxyMonitorInterface(req *pb.MonitorInterfaceRequest, stream grpc.ServerStreamingServer[pb.MonitorInterfaceResponse], release func()) (error, bool) {
	conn, err := s.dialPeer(stream.Context())
	if err != nil {
		return err, false
	}
	defer conn.Close()

	// Stamp the no-peer hop marker so the peer serves this request LOCALLY and
	// never proxies it back to us — the strict one-hop bound that closes the
	// #5497 A->B->A recursion (mirrors the chassis-forwarding proxy).
	ctx := metadata.AppendToOutgoingContext(stream.Context(), monitorNoPeerMarker, "1")

	// #11082: bind the stream token to THESE request arguments so a
	// captured token cannot be replayed with different args in-window.
	// The method-only token (via creds) still travels for the connection
	// gate; the peer's handler verifies this one against the received req.
	if key := s.fabricAuthKey(); len(key) > 0 {
		if digest, derr := fabricRequestDigest(req); derr == nil {
			if tok := fabricAuthTokenHexForDigest(key, time.Now(), pb.BpfrxService_MonitorInterface_FullMethodName, digest); tok != "" {
				ctx = metadata.AppendToOutgoingContext(ctx, fabricAuthArgsBoundKey, tok)
			}
		}
	}

	client := pb.NewBpfrxServiceClient(conn)
	peerStream, _, estCancel, err := establishMonitorInterfacePeerStream(ctx, func(estCtx context.Context) (monitorInterfacePeerStream, error) {
		return client.MonitorInterface(estCtx, req)
	})
	if err != nil {
		return err, false
	}
	defer estCancel()

	return forwardMonitorInterfaceFrames(peerStream, stream, ctx, release)
}

func monitorSummaryModeFromProto(mode pb.MonitorInterfaceSummaryMode) monitoriface.SummaryMode {
	switch mode {
	case pb.MonitorInterfaceSummaryMode_MONITOR_INTERFACE_SUMMARY_MODE_PACKETS:
		return monitoriface.SummaryModePackets
	case pb.MonitorInterfaceSummaryMode_MONITOR_INTERFACE_SUMMARY_MODE_BYTES:
		return monitoriface.SummaryModeBytes
	case pb.MonitorInterfaceSummaryMode_MONITOR_INTERFACE_SUMMARY_MODE_DELTA:
		return monitoriface.SummaryModeDelta
	case pb.MonitorInterfaceSummaryMode_MONITOR_INTERFACE_SUMMARY_MODE_RATE:
		return monitoriface.SummaryModeRate
	default:
		return monitoriface.SummaryModeCombined
	}
}
