package grpcapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	dpformat "github.com/psaab/xpf/pkg/dataplane/userspace/format"
	"github.com/psaab/xpf/pkg/factoryreset"
	"github.com/psaab/xpf/pkg/flowexport"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/peerclient"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	maxDynamicAddressShrinkAckReasonBytes = 512
	maxUpgradeHandoffTimeout              = 10 * time.Minute
)

// parseUpgradeHandoffTimeout parses the optional in-service-upgrade
// SystemAction Target ("handoff-timeout=<duration>"). Empty Target uses
// cluster.DefaultUpgradeHandoffTimeout (10s). Scripted upgrade callers pass
// their configured --drain-deadline so slow peer handoffs are not prematurely
// rolled back at 10s while pre-#19451 daemons ignore req.Target (#19451).
func parseUpgradeHandoffTimeout(target string) (time.Duration, error) {
	if target == "" {
		return cluster.DefaultUpgradeHandoffTimeout, nil
	}
	raw, ok := strings.CutPrefix(target, "handoff-timeout=")
	if !ok || raw == "" {
		return 0, fmt.Errorf("invalid in-service-upgrade target %q (want handoff-timeout=<duration>)", target)
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 || d > maxUpgradeHandoffTimeout {
		return 0, fmt.Errorf("invalid in-service-upgrade handoff-timeout %q (must be > 0 and <= %s)", raw, maxUpgradeHandoffTimeout)
	}
	return d, nil
}

// proxyPeerTimeout sizes the deadline for a forwarded SystemAction via
// the shared peerclient table (#16154): ordinary actions keep the
// historical 5s budget; a forwarded node-targeted cluster failover
// (#15081) runs the peer's full RequestPeerFailover sequence (ACK +
// settle + commit, each bounded well above 5s), so it uses the
// cluster-budget sizing. The deadline is still applied here, on this
// surface's ctx; only the sizing table is shared.
func proxyPeerTimeout(req *pb.SystemActionRequest) time.Duration {
	action := ""
	if req != nil {
		action = req.Action
	}
	return peerclient.TimeoutFor(action)
}

func (s *Server) proxyPeerSystemAction(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	return s.proxyPeerSystemActionWithPersistentNatGeneration(ctx, req, "", 0)
}

func (s *Server) proxyPeerSystemActionWithPersistentNatGeneration(
	ctx context.Context,
	req *pb.SystemActionRequest,
	origin string,
	generation uint64,
) (*pb.SystemActionResponse, error) {
	resp, err, _ := s.proxyPeerSystemActionSent(ctx, req, origin, generation)
	return resp, err
}

// proxyPeerSystemActionSent is proxyPeerSystemActionWithPersistentNatGeneration
// that also reports whether the request reached the peer (#18559 keys its
// local-resign fallback on this). sent is false only when NO fabric address
// accepted a TCP connection (dialPeerReached, peerclient.ProbeFabricTCP). A
// peer that accepted one and then failed the dial's GetStatus probe was
// reached; so was every RPC that was issued, whatever error it returned.
func (s *Server) proxyPeerSystemActionSent(
	ctx context.Context,
	req *pb.SystemActionRequest,
	origin string,
	generation uint64,
) (resp *pb.SystemActionResponse, err error, sent bool) {
	peerCtx, cancel := context.WithTimeout(ctx, proxyPeerTimeout(req))
	defer cancel()
	// #14580: origin/generation ride inside the signed request body (see
	// persistent_nat_clear_generation_14580.go), never unsigned metadata.
	forwardedReq := persistentNatClearRequestWithGeneration(req, origin, generation)
	peerCtx = metadata.AppendToOutgoingContext(peerCtx, "x-peer-forwarded", "1")
	if s.peerSystemActionFn != nil {
		resp, err = s.peerSystemActionFn(peerCtx, forwardedReq)
		return resp, err, true
	}
	conn, reached, err := s.dialPeerReached(peerCtx)
	if err != nil {
		return nil, err, reached
	}
	defer conn.Close()
	resp, err = pb.NewBpfrxServiceClient(conn).SystemAction(peerCtx, forwardedReq)
	return resp, err, true
}

// failoverProxyTimeoutOutcome reconciles a forwarded node-targeted
// failover whose proxy leg reported a deadline outcome against current
// RG ownership via the shared peerclient reconciliation table
// (#16154, #15081). The forwarded call may have committed on the peer
// after the proxy gave up, so a bare DeadlineExceeded would tell the
// operator the failover failed and invite a retry of an
// already-completed move. When the error is not a deadline outcome, or
// the op is not a proxyable failover, it returns (nil, false) and the
// caller relays the original error unchanged. Otherwise it returns the
// reconciled outcome: (resp, nil) for a committed transfer,
// (nil, codes.Unknown error carrying the verify text) for an unknown
// one (#16432) — SystemActionResponse carries only message, so the
// RPC status is the only machine-readable verdict; an unknown outcome
// must not share the committed OK status, or a status-checking client
// may proceed (drain/reboot the old owner) although ownership did not
// move. The gRPC dialer, its RPC deadline, and its signed-request
// metadata stay in this package; only the pure reconciliation is
// shared.
func (s *Server) failoverProxyTimeoutOutcome(op clusterfailover.Op, err error) (*pb.SystemActionResponse, error, bool) {
	var view peerclient.Ownership
	if s.cluster != nil {
		view = s.cluster
	}
	message, outcome := peerclient.Reconcile(view, op, err)
	switch outcome {
	case peerclient.OutcomeCommitted:
		return &pb.SystemActionResponse{Message: message}, nil, true
	case peerclient.OutcomeUnknown:
		return nil, status.Error(codes.Unknown, message), true
	default:
		return nil, nil, false
	}
}

// proxyClusterFailover forwards a validated node-targeted failover op
// to the peer and reconciles a proxy deadline outcome against current
// ownership (#15081), so the operator never receives a bare
// DeadlineExceeded for a transfer the peer may have committed. A
// committed-after-timeout transfer reports OK; an unknown outcome
// (ownership did not move, or the peer is unreachable) returns
// codes.Unknown with the verify text (#16432), so a status-checking
// client can distinguish the two without parsing the message.
func (s *Server) proxyClusterFailover(ctx context.Context, req *pb.SystemActionRequest, op clusterfailover.Op) (*pb.SystemActionResponse, error) {
	resp, err, _, _ := s.proxyClusterFailoverSent(ctx, req, op)
	return resp, err
}

// proxyClusterFailoverSent is proxyClusterFailover that also reports whether
// the request reached the peer (sent: false only for the #18585 clock refusal
// and for a dial where no fabric address accepted a connection,
// proxyPeerSystemActionSent) and whether the result was RECONCILED from a
// proxy deadline against the cached heartbeat view (#15081/#16432) rather
// than answered by the peer. #18559 keys on the second: a reconciled
// "committed" is this node's cached view of the peer, not the peer's answer,
// and must never authorize a local resign.
func (s *Server) proxyClusterFailoverSent(ctx context.Context, req *pb.SystemActionRequest, op clusterfailover.Op) (resp *pb.SystemActionResponse, err error, sent, reconciled bool) {
	// #18585: refuse up front, with the measured skew and the remedy, when
	// the peer's clock is past the point where the fabric token can ever
	// verify. Below that bound (or with no fresh measurement) the request is
	// proxied exactly as before.
	if s.cluster != nil {
		if err := s.cluster.CrossNodeFabricClockError(op.Node); err != nil {
			return nil, status.Error(codes.FailedPrecondition, err.Error()), false, false
		}
	}
	resp, err, sent = s.proxyPeerSystemActionSent(ctx, req, "", 0)
	if err != nil {
		if outcome, oerr, ok := s.failoverProxyTimeoutOutcome(op, err); ok {
			return outcome, oerr, sent, true
		}
		if st, ok := status.FromError(err); ok {
			return nil, st.Err(), sent, false
		}
		return nil, status.Errorf(codes.Unavailable, "peer cluster failover proxy failed: %v", err), sent, false
	}
	return resp, nil, sent, false
}

// untargetedPeerTransfer runs an untargeted RG failover issued on the RG's
// owner as the node-targeted transfer to the peer (#18559). The decision and
// the outcome rules are documented with clusterfailover.UntargetedPeerTransfer.
//
// done=false means the form did not qualify (RG0, a non-owner, a dead peer)
// and the caller runs the plain local resign, as before #18559. When done is
// true resp/err is the command's result, including every local resign the
// transfer path itself derives (dual-active, never reached), which is fenced
// to the ownership epoch captured before sending.
func (s *Server) untargetedPeerTransfer(ctx context.Context, op clusterfailover.Op) (resp *pb.SystemActionResponse, err error, done bool) {
	localPrimary, epoch := s.cluster.LocalMastershipSnapshot(op.RG)
	target, ok := clusterfailover.UntargetedPeerTransfer(op, s.cluster.NodeID(), localPrimary, s.cluster.PeerAlive())
	if !ok {
		return nil, nil, false
	}
	slog.Info("cluster failover: running the untargeted failover on the owner as a make-before-break transfer to the peer",
		"rg", op.RG, "target_node", target.Node, "epoch", epoch)
	pinReq := &pb.SystemActionRequest{
		Action: target.Action(),
		Target: clusterfailover.DualActivePinTarget,
	}
	resp, err, sent, reconciled := s.proxyClusterFailoverSent(ctx, pinReq, target)
	if reconciled {
		// The proxy deadline was reconciled against this node's CACHED view
		// of the peer (#15081/#16432/#19033): the outcome is returned exactly
		// as the targeted form returns it, and nothing resigns. When this node
		// is still primary, peerclient.Reconcile returns codes.Unknown rather
		// than OK so a stale cached "peer is primary" bit neither claims the
		// group moved nor authorizes a resign (review N1 / #19033).
		slog.Info("cluster failover: the untargeted transfer's proxy deadline was reconciled from the heartbeat view; returning that outcome, not resigning",
			"rg", op.RG, "target_node", target.Node, "err", err, "reply", resp.GetMessage())
		return resp, err, true
	}
	if err == nil {
		primaryNow, epochNow := s.cluster.LocalMastershipSnapshot(op.RG)
		token, pinned := clusterfailover.ParseDualActivePinnedReply(resp.GetMessage(), op.RG, target.Node)
		switch {
		case !primaryNow:
			if pinned {
				// #19029: this node left primary while Phase 1 pinned the
				// peer. Release the unconfirmed pin so it does not wedge
				// subsequent failovers, and do NOT leak the internal
				// "(dual-active hold pinned: N)" wire token to the operator.
				s.releaseDualActivePeerHold(target, token)
				msg, hasOwner := untargetedNoLongerPrimaryReply(s.cluster, op.RG, target.Node)
				if !hasOwner {
					return nil, status.Error(codes.Unknown, msg), true
				}
				return &pb.SystemActionResponse{Message: msg}, nil, true
			}
			// The committed transfer demoted this node (the #5640 fence
			// runs before the peer's ACK).
			return resp, nil, true
		case epochNow != epoch:
			// Demoted and made primary again before this reply arrived (a
			// newer move or an automatic election): that ownership stands.
			if pinned {
				s.releaseDualActivePeerHold(target, token)
			}
			slog.Warn("cluster failover: ownership changed during the untargeted transfer (primary again at a newer epoch); not resigning",
				"rg", op.RG, "target_node", target.Node, "epoch", epoch, "epoch_now", epochNow, "reply", resp.GetMessage())
			return nil, status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, target.Node, resp.GetMessage())), true
		default:
			if ctxErr := ctx.Err(); ctxErr != nil {
				if pinned {
					s.releaseDualActivePeerHold(target, token)
				}
				return nil, status.FromContextError(ctxErr).Err(), true
			}
			if !pinned {
				// #19029: never resign locally on a bare "already primary"
				// reply (e.g. a legacy peer during rolling upgrade). Without a
				// peer-locked dual-active hold + Phase 2 confirmation, the
				// peer can yield on lower priority before we resign, leaving
				// both nodes non-primary. Fail closed so this node keeps the RG.
				slog.Warn("cluster failover: peer answered success while this node is still primary without confirming a dual-active hold; not resigning (#19029)",
					"rg", op.RG, "target_node", target.Node, "reply", resp.GetMessage())
				return nil, status.Error(codes.FailedPrecondition,
					clusterfailover.UntargetedDualActiveUnconfirmedMessage(op.RG, target.Node, resp.GetMessage())), true
			}
			slog.Info("cluster failover: peer pinned dual-active primaryship; confirming before fenced resign (#19029)",
				"rg", op.RG, "target_node", target.Node, "token", token)
			resp, err = s.untargetedCoordinatedDualActiveResign(ctx, op, target, epoch, token)
			return resp, err, true
		}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		// The caller gave up; it cannot observe a resign, so none runs.
		return nil, status.FromContextError(ctxErr).Err(), true
	}
	if !sent {
		slog.Info("cluster failover: the transfer request never reached the peer; falling back to the local resign (the peer claims the group on its next heartbeat)",
			"rg", op.RG, "target_node", target.Node, "reason", err)
		resp, err = s.untargetedFencedResign(ctx, op, target.Node, epoch, clusterfailover.ResignNoteUnreachable)
		return resp, err, true
	}
	slog.Warn("cluster failover: the peer did not complete the transfer; not resigning locally",
		"rg", op.RG, "target_node", target.Node, "err", err)
	return nil, untargetedTransferError18559(op.RG, target.Node, err), true
}

// untargetedFencedResign is the local resign the untargeted transfer path
// derives (#18559): never for a cancelled caller, and only while this node is
// still primary at the epoch captured before the transfer
// (Manager.ManualFailoverIfMastership), so it cannot demote an owner a newer
// incarnation installed. A node that is no longer primary at all replies OK
// when the peer reports primary (the group already moved, as asked), or
// codes.Unknown when no node reports primary yet (#19033); primary again at a
// newer epoch is reported (codes.Aborted), not acted on.
func (s *Server) untargetedFencedResign(ctx context.Context, op clusterfailover.Op, targetNode int, epoch uint64, note string) (*pb.SystemActionResponse, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, status.FromContextError(ctxErr).Err()
	}
	outcome, err := s.cluster.ManualFailoverIfMastership(op.RG, epoch)
	if errors.Is(err, cluster.ErrNoLongerPrimary) {
		slog.Info("cluster failover: the group already left this node during the untargeted request; nothing to resign",
			"rg", op.RG, "target_node", targetNode, "err", err)
		msg, hasOwner := untargetedNoLongerPrimaryReply(s.cluster, op.RG, targetNode)
		if !hasOwner {
			// #19033: no node reports primary yet (ownerless / mid-election).
			// Return codes.Unknown so a status-checking client does not read
			// OK as "moved".
			return nil, status.Error(codes.Unknown, msg)
		}
		return &pb.SystemActionResponse{Message: msg}, nil
	}
	if errors.Is(err, cluster.ErrMastershipChanged) {
		return nil, status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, targetNode, ""))
	}
	if errors.Is(err, cluster.ErrDualActiveHoldActive) {
		return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "%v", err)
	}
	if outcome == cluster.FailoverSuperseded {
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed", op.RG),
		}, nil
	}
	return &pb.SystemActionResponse{Message: clusterfailover.LocalResignMessage(op.RG, note)}, nil
}

// untargetedCoordinatedDualActiveResign runs Phase 2 of #19029 coordinated
// dual-active resolution: after this node's pre-hook barrier succeeds (and
// while failoverInProgress[rg] is held), it confirms under the peer's lock
// that the peer STILL holds primaryship under token before demoting. Any
// confirmation failure, timeout, cancel, or local-hold conflict aborts without
// demoting this node and best-effort releases the peer's pin.
func (s *Server) untargetedCoordinatedDualActiveResign(ctx context.Context, op, target clusterfailover.Op, epoch, token uint64) (*pb.SystemActionResponse, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		s.releaseDualActivePeerHold(target, token)
		return nil, status.FromContextError(ctxErr).Err()
	}
	var confirmErr error
	confirmed := false
	confirm := func() error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			confirmErr = status.FromContextError(ctxErr).Err()
			return confirmErr
		}
		if s.cluster != nil {
			if err := s.cluster.CrossNodeFabricClockError(target.Node); err != nil {
				confirmErr = status.Error(codes.FailedPrecondition,
					clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
				return confirmErr
			}
		}
		confirmReq := &pb.SystemActionRequest{
			Action: target.Action(),
			Target: clusterfailover.DualActiveConfirmTarget(token),
		}
		// #19029: cap the Phase 2 confirm RPC strictly below half of the
		// peer's hold grace (DualActiveConfirmBudget, <= 3s) instead of
		// inheriting the 46s proxy failover budget. A stalled confirm RPC
		// must never outlive the peer's hold and authorize a demotion after
		// the peer has already expired and yielded.
		confirmCtx, cancelConfirm := context.WithTimeout(ctx, s.cluster.DualActiveConfirmBudget())
		defer cancelConfirm()
		confirmResp, err, _ := s.proxyPeerSystemActionSent(confirmCtx, confirmReq, "", 0)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				confirmErr = status.FromContextError(ctxErr).Err()
				return confirmErr
			}
			if errors.Is(confirmCtx.Err(), context.DeadlineExceeded) {
				confirmErr = status.Error(codes.DeadlineExceeded,
					clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, "dual-active confirmation RPC timed out"))
				return confirmErr
			}
			st := status.Convert(err)
			code := st.Code()
			if code == codes.OK || code == codes.Unknown {
				code = codes.Unavailable
			}
			confirmErr = status.Error(code,
				clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, st.Message()))
			return confirmErr
		}
		if !clusterfailover.ParseDualActiveConfirmedReply(confirmResp.GetMessage(), op.RG, target.Node, token) {
			confirmErr = status.Error(codes.FailedPrecondition,
				clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node,
					fmt.Sprintf("unexpected confirmation reply %q", confirmResp.GetMessage())))
			return confirmErr
		}
		confirmed = true
		return nil
	}
	outcome, err := s.cluster.ManualFailoverIfMastershipWithConfirm(op.RG, epoch, confirm)
	if confirmErr != nil {
		s.releaseDualActivePeerHold(target, token)
		return nil, confirmErr
	}
	if errors.Is(err, cluster.ErrDualActiveConfirmBudgetExceeded) {
		s.releaseDualActivePeerHold(target, token)
		return nil, status.Error(codes.DeadlineExceeded,
			clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
	}
	if errors.Is(err, cluster.ErrNoLongerPrimary) {
		st, known := s.cluster.LocalGroupState(op.RG)
		if !confirmed || !known || st != cluster.StateSecondaryHold {
			// #19029: if the hold was never confirmed, or this node moved to
			// ordinary Secondary (so it will not emit a SecondaryHold
			// heartbeat to clear a confirmed hold on the peer), release the
			// token promptly so the peer is not wedged for the full grace.
			s.releaseDualActivePeerHold(target, token)
		}
		slog.Info("cluster failover: the group already left this node during the untargeted request; nothing to resign",
			"rg", op.RG, "target_node", target.Node, "err", err)
		msg, hasOwner := untargetedNoLongerPrimaryReply(s.cluster, op.RG, target.Node)
		if !hasOwner {
			return nil, status.Error(codes.Unknown, msg)
		}
		return &pb.SystemActionResponse{Message: msg}, nil
	}
	if errors.Is(err, cluster.ErrMastershipChanged) {
		s.releaseDualActivePeerHold(target, token)
		return nil, status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, target.Node, ""))
	}
	if errors.Is(err, cluster.ErrDualActiveHoldActive) {
		s.releaseDualActivePeerHold(target, token)
		return nil, status.Error(codes.FailedPrecondition,
			clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
	}
	if err != nil {
		s.releaseDualActivePeerHold(target, token)
		return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	if outcome == cluster.FailoverSuperseded {
		s.releaseDualActivePeerHold(target, token)
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed", op.RG),
		}, nil
	}
	return &pb.SystemActionResponse{Message: clusterfailover.LocalResignMessage(op.RG, clusterfailover.ResignNoteDualActive)}, nil
}

// releaseDualActivePeerHold sends a best-effort token-matched release to the
// peer when this node aborts a dual-active handoff without demoting, so the
// peer returns to normal dual-active election immediately instead of waiting
// for the bounded hold grace to expire (#19029).
func (s *Server) releaseDualActivePeerHold(target clusterfailover.Op, token uint64) {
	if token == 0 {
		return
	}
	releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err, _ := s.proxyPeerSystemActionSent(releaseCtx, &pb.SystemActionRequest{
		Action: target.Action(),
		Target: clusterfailover.DualActiveReleaseTarget(token),
	}, "", 0)
	if err != nil {
		slog.Debug("cluster failover: best-effort release of peer dual-active hold failed; bounded grace remains as fallback",
			"rg", target.RG, "target_node", target.Node, "token", token, "err", err)
	}
}

// untargetedNoLongerPrimaryReply is clusterfailover.UntargetedNoLongerPrimaryMessage
// filled from mgr: this node's state now, the peer as owner when the heartbeat
// view reports it primary, and whether any owner is reported.
func untargetedNoLongerPrimaryReply(mgr *cluster.Manager, rg, peerNode int) (msg string, hasOwner bool) {
	// #19169: the reply needs only the state, so no transfer-readiness
	// callback (routing discovery, then FRR) runs before it.
	state := "not primary"
	if st, known := mgr.LocalGroupState(rg); known {
		state = st.String()
	}
	owner := -1
	if mgr.IsPeerPrimary(rg) {
		owner = peerNode
	}
	return clusterfailover.UntargetedNoLongerPrimaryMessage(rg, state, owner), owner >= 0
}

// untargetedTransferError18559 names the transfer in a failure the peer
// returned and keeps its gRPC code. codes.Unknown is passed through verbatim:
// it is the #16432 verify-before-retry outcome and its text already says so.
// Anything else gains what happened, whose redundancy group the peer's text
// means, and the next step for its class (clusterfailover.ClassifyRefusal).
func untargetedTransferError18559(rg, targetNode int, err error) error {
	st := status.Convert(err)
	if st.Code() == codes.Unknown {
		return st.Err()
	}
	class := clusterfailover.ClassifyRefusal(st.Code().String(), st.Message())
	return status.Error(st.Code(), clusterfailover.UntargetedTransferRefusal(rg, targetNode, class, st.Message()))
}

// logSystemAction records a destructive maintenance action to the configstore
// audit journal BEFORE it executes (#4108 F8). The store append is synchronous
// and fsynced, so an attributable record is durable on disk before the action
// runs — the slog.Warn line only reaches journald, which does not survive a
// reboot. For reboot/halt/power-off the on-disk journal record persists across
// the reboot; for zeroize the wipe now deliberately removes .config.journal
// (#4576 — a completed factory reset must not hand its audit log to the next
// tenant), so the durable cross-wipe trail is the pre-execution fsync (an
// interrupted wipe still leaves it) plus any remote syslog collector.
// Best-effort: a journal write failure never blocks a confirmed power/wipe
// action (the store layer warns rather than failing).
func (s *Server) logSystemAction(action string, ctx context.Context) {
	if s.store == nil {
		return
	}
	sessionID := connSessionID(ctx)
	s.store.LogSystemActionAs(action, journalPrincipalForContext(s, ctx, sessionID))
}

// schedulePowerAction runs `systemctl <arg>` after a 1s grace so the RPC
// response reaches the client first. It is a package var so a test can drive
// the reboot/halt/power-off SystemAction verbs (to assert the #4108 F8 journal
// wiring) WITHOUT actually taking the host down.
var schedulePowerAction = func(systemctlArg string) {
	go func() {
		time.Sleep(1 * time.Second)
		// context.Background(): a confirmed power action must not be
		// cancelled by client disconnect. Errors ignored as before.
		runTimeout(context.Background(), "systemctl", systemctlArg)
	}()
}

// scheduleStopDaemon stops xpfd after a 1s grace so the zeroize RPC response
// reaches the client before the daemon exits (#5281). A completed factory reset
// MUST stop the daemon: otherwise xpfd keeps running with the pre-wipe
// in-memory ActiveConfig and re-renders the erased secrets on the next reconcile
// / commit / HA-sync — the incomplete-wipe window this closes. It mirrors the
// local `request system zeroize` CLI path (pkg/cli), which likewise runs
// `systemctl stop xpfd` after the wipe. It is a package var so a test can assert
// the stop is scheduled WITHOUT actually stopping a running daemon, and is
// scheduled ONLY on a fully-successful wipe (never on a fail-closed partial
// wipe). The daemon has already entered the terminal reset generation (see
// ZeroizeFn), so the ~1s grace cannot re-render anything.

// Reset stop-verification seams. Production stops xpfd after the grace,
// then polls until the unit is inactive; tests stub the timing, the unit
// runner, and the active probe to drive the monitor synchronously.
var (
	zeroizeStopGrace        = time.Second
	zeroizeStopVerifyBudget = 30 * time.Second
	zeroizeStopVerifyPoll   = time.Second
	zeroizeStopDaemonUnit   = func() error {
		// context.Background(): a confirmed factory reset must not be cancelled
		// by client disconnect.
		return runTimeout(context.Background(), "systemctl", "stop", "xpfd")
	}
	zeroizeDaemonUnitActive = func() bool {
		_, err := combinedOutputTimeoutUnlimited(context.Background(), "systemctl", "is-active", "--quiet", "xpfd")
		return err == nil
	}
)

var scheduleStopDaemon = func() {
	go func() {
		if err := resetStopMonitor(); err != nil {
			slog.Error("factory reset: stop verification failed", "err", err)
		}
	}()
}

// resetStopMonitor stops xpfd after the grace and verifies the unit went
// inactive. A stop that cannot be verified leaves the daemon serving
// pre-wipe in-memory state behind a clean receipt with the post-stop
// helper sweep never run, so it marks the handoff dirty (gating N+1
// provisioning until a clean reset) instead of failing silently.
func resetStopMonitor() error {
	time.Sleep(zeroizeStopGrace)
	stopErr := zeroizeStopDaemonUnit()
	deadline := time.Now().Add(zeroizeStopVerifyBudget)
	for zeroizeDaemonUnitActive() && time.Now().Before(deadline) {
		time.Sleep(zeroizeStopVerifyPoll)
	}
	if stopErr == nil && !zeroizeDaemonUnitActive() {
		return nil
	}
	reason := "xpfd still active after reset stop"
	if stopErr != nil {
		reason = fmt.Sprintf("xpfd stop failed: %v", stopErr)
	}
	slog.Error("factory reset: daemon stop unverified; marking reset handoff dirty", "reason", reason)
	return configstore.MarkResetHandoffDirty(reason)
}

// zeroizeConfigRoot resolves the CONFIGURED config root the factory-reset wipe
// must erase — the directory and base name of the store's `-config` path
// (configstore.Store.ConfigPath), the SAME path the daemon loads config from and
// persists the .configdb SSOT / rollback slots / journal to (#5280). Deriving it
// from the store (rather than a hardcoded /etc/xpf) guarantees the wipe targets
// exactly the root the running daemon uses: a daemon started with
// `-config /srv/xpf/site.conf` erases /srv/xpf, not /etc/xpf.
//
// Fail CLOSED: if the store is absent or carries no config path we CANNOT know
// which root holds the prior tenant's secrets, so we return an error rather than
// silently wiping the wrong/nothing (which would report a clean reset while
// secrets survive). In production the daemon always wires a store built from a
// non-empty `-config` path (daemon.New / configstore.New), so this guard only
// trips in a degenerate build.
func (s *Server) zeroizeConfigRoot() (configDir, configBase string, err error) {
	if s.store == nil {
		return "", "", fmt.Errorf("zeroize: config store unavailable; cannot determine configured config root to erase")
	}
	p := s.store.ConfigPath()
	if p == "" {
		return "", "", fmt.Errorf("zeroize: config store has no config path; cannot determine configured config root to erase")
	}
	dir := filepath.Dir(p)
	// #5684: refuse if the resolved root is a shared/parent/system directory. A
	// custom -config placed directly in a shared directory (or a directory-shaped
	// -config, where filepath.Dir climbs to the PARENT) would otherwise turn the
	// factory reset into a broad deletion of *.conf / .configdb / tls siblings xpf
	// does not own. Fail CLOSED here, BEFORE runZeroize enters the terminal reset
	// generation or performZeroizeWipe touches any leg.
	// #9897 F-040: validate the RESOLVED root, not just the lexical path — a
	// link into a forbidden directory must be refused at this early gate too.
	// The ORIGINAL path is still returned (the wipe primitive re-resolves
	// authoritatively), so ordinary callers observe byte-identical roots.
	if _, err := configstore.ResolveFactoryResetRoot(dir); err != nil {
		return "", "", err
	}
	return dir, filepath.Base(p), nil
}

// zeroizePendingWipe / zeroizeUngatedWipe are grpcapi's dispatch seams
// to the factoryreset wipe (#16138 fold-2). Production values are the
// statically-bound factoryreset entries; grpcapi's own tests swap them
// (via stubZeroizeWipes) to capture the wipe at this boundary without
// touching factoryreset internals — factoryreset itself has no
// dispatch variable at all.
var (
	zeroizePendingWipe        = factoryreset.PerformZeroizeWipePendingWithInventory
	zeroizeUngatedWipe        = factoryreset.PerformZeroizeWipeUngated
	zeroizePendingWipeAbandon = factoryreset.PerformZeroizeWipePendingAbandonDDNS
	zeroizeUngatedWipeAbandon = factoryreset.PerformZeroizeWipeUngatedAbandonDDNS
)

// runZeroize erases on-disk state for a factory reset. It routes through the
// daemon-owned apply gate (ZeroizeFn) when wired (#5281): the daemon acquires
// its apply semaphore, enters the terminal reset generation, and runs the
// performZeroizeWipe primitive while quiesced, so no concurrent or subsequent
// commit / HA-sync / reconcile re-creates the erased state. When ZeroizeFn is
// nil (NoDataplane / a bare unit-test Server with no daemon), it falls back to
// an ungated direct wipe — the pre-#5281 behavior — which is acceptable because
// there is no running reconcile loop to race in that build.
//
// The wipe target is the CONFIGURED config root (zeroizeConfigRoot), not a
// hardcoded /etc/xpf (#5280). Resolution happens BEFORE the gate so a root we
// cannot determine fails closed without entering the terminal reset generation.
// When abandonDDNS is true (#19369), the local-only override is threaded to
// both the daemon transaction (via factoryreset.WithAbandonPublishedRecords)
// and the wipe primitive so unwithdrawable DDNS ownership is logged and
// discarded locally rather than wedging factory reset.
func (s *Server) runZeroize(ctx context.Context, abandonDDNS bool) error {
	configDir, configBase, err := s.zeroizeConfigRoot()
	if err != nil {
		return err
	}
	// #7173: use the store's configured archive dir when set. Custom paths are
	// passed through so FactoryResetArchiveDir can refuse paths xpf does not
	// own. The default archive remains xpf-owned even when archival is disabled
	// (existing snapshots are not pruned on disable) or before applyConfig has
	// initialized the store, so an empty configured dir must fall back to it.
	archiveDir := configstore.DefaultArchiveDir
	if s.store != nil {
		if configuredArchiveDir := s.store.ArchiveDir(); configuredArchiveDir != "" {
			archiveDir = configuredArchiveDir
		}
	}
	// Snapshot configured firewall-log names and the helper state path
	// immediately before the shared wipe runs. This closure executes
	// inside ZeroizeFn's apply gate, so a commit that was waiting for the
	// gate cannot add a destination (or change the helper state file)
	// after the snapshot and escape erasure (#10300): snapshotting
	// before the gate would let an interleaving commit move the state
	// file first, recording a stale path the boot repair then sweeps
	// instead of the residue. The wipe erases the config both derive
	// from, and daemon post-verification plus boot repair need the
	// pre-wipe path recorded in the flag.
	wipe := func() error {
		logInventory := factoryreset.ZeroizeLogInventoryFromConfig(s.store.ActiveConfig())
		helperPath := dpuserspace.StateFilePathForConfig(s.store.ActiveConfig())
		if abandonDDNS {
			return zeroizePendingWipeAbandon(configDir, configBase, archiveDir, logInventory, helperPath)
		}
		return zeroizePendingWipe(configDir, configBase, archiveDir, logInventory, helperPath)
	}
	if s.zeroizeFn != nil {
		callCtx := ctx
		if abandonDDNS {
			callCtx = factoryreset.WithAbandonPublishedRecords(ctx)
		}
		return s.zeroizeFn(callCtx, wipe)
	}
	// Ungated fallback (no daemon): snapshot the helper path for the
	// wipe's own helper sweep + verification, since no post-verify
	// follows. A custom path outside the wiped dirs would otherwise
	// survive under a clean receipt.
	helperPath := dpuserspace.StateFilePathForConfig(s.store.ActiveConfig())
	if abandonDDNS {
		return zeroizeUngatedWipeAbandon(configDir, configBase, archiveDir, factoryreset.ZeroizeLogInventoryFromConfig(s.store.ActiveConfig()), helperPath)
	}
	return zeroizeUngatedWipe(configDir, configBase, archiveDir, factoryreset.ZeroizeLogInventoryFromConfig(s.store.ActiveConfig()), helperPath)
}

func (s *Server) acknowledgeDynamicAddressShrink(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	principal, ok := authorizedPrincipalFromContext(ctx)
	if !ok || principal.Source == authz.SourceNone {
		return nil, status.Error(codes.Unauthenticated, "dynamic-address shrink acknowledgement requires an authenticated principal")
	}
	if req.Target == "" || strings.TrimSpace(req.Target) != req.Target {
		return nil, status.Error(codes.InvalidArgument, "dynamic-address shrink acknowledgement requires an exact feed name")
	}
	if req.CandidateId == 0 {
		return nil, status.Error(codes.InvalidArgument, "dynamic-address shrink acknowledgement requires a positive candidate ID")
	}
	if len(req.CandidateHash) != 64 || len(req.BaselineHash) != 64 || req.CandidateOldCount == 0 {
		return nil, status.Error(codes.InvalidArgument, "dynamic-address shrink acknowledgement requires candidate and baseline SHA-256 hashes and positive old count")
	}
	if len(req.Reason) > maxDynamicAddressShrinkAckReasonBytes {
		return nil, status.Errorf(codes.InvalidArgument, "acknowledgement reason exceeds %d bytes", maxDynamicAddressShrinkAckReasonBytes)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, status.Error(codes.InvalidArgument, "dynamic-address shrink acknowledgement requires a reason")
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return nil, status.Error(codes.InvalidArgument, "acknowledgement reason must not contain control characters")
		}
	}
	if s.feedsAckFn == nil {
		return nil, status.Error(codes.Unavailable, "dynamic-address feed acknowledgement unavailable")
	}
	if s.feedsFn == nil || s.store == nil {
		return nil, status.Error(codes.Unavailable, "dynamic-address feed state or audit journal unavailable")
	}
	feed, exists := s.feedsFn()[req.Target]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "dynamic-address feed %q not found", req.Target)
	}
	if !feed.ShrinkRefused {
		return nil, status.Errorf(codes.FailedPrecondition, "dynamic-address feed %q has no current refused shrink", req.Target)
	}
	if feed.ShrinkRefusalID != req.CandidateId ||
		feed.ShrinkCandidateHash != req.CandidateHash ||
		feed.ShrinkBaselineHash != req.BaselineHash ||
		feed.ShrinkCandidateOldCount != int(req.CandidateOldCount) ||
		feed.ShrinkCandidateNewCount != int(req.CandidateNewCount) {
		return nil, status.Errorf(codes.FailedPrecondition, "dynamic-address feed %q refusal candidate tuple is stale", req.Target)
	}

	actor := journalPrincipalForContext(s, ctx, connSessionID(ctx))
	if err := s.feedsAckFn(req.Target, req.CandidateId, req.CandidateHash, req.BaselineHash, int(req.CandidateOldCount), int(req.CandidateNewCount), actor, reason); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "dynamic-address feed %q shrink acknowledgement rejected: %v", req.Target, err)
	}
	detail := fmt.Sprintf("%s feed=%q candidate_id=%d candidate_sha256=%q baseline_sha256=%q old_count=%d new_count=%d reason=%q",
		req.Action, req.Target, req.CandidateId, req.CandidateHash, req.BaselineHash, req.CandidateOldCount, req.CandidateNewCount, reason)
	s.store.LogSystemActionAs(detail, actor)
	return &pb.SystemActionResponse{
		Message: fmt.Sprintf("Acknowledged refused shrink candidate %d for dynamic-address feed %q", req.CandidateId, req.Target),
	}, nil
}

func (s *Server) SystemAction(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "system action request is required")
	}
	if strings.HasPrefix(req.Action, "userspace-attest:arm:") {
		principal, ok := authorizedPrincipalFromContext(ctx)
		if !ok || !d11LedgerPrincipalAllowed(principal, s.d11AuthorizationConfig()) {
			return nil, status.Error(codes.PermissionDenied, "D11 attestation arm requires root or configured superuser")
		}
		if s.d11ArmFn == nil {
			return nil, status.Error(codes.Unavailable, "D11 attestation authority unavailable")
		}
		parts := strings.Split(strings.TrimPrefix(req.Action, "userspace-attest:arm:"), ":")
		if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
			return nil, status.Error(codes.InvalidArgument, "usage: userspace-attest:arm:<run_id>:<permit_epoch>:<marker_hex>")
		}
		permitEpoch, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil || permitEpoch == 0 {
			return nil, status.Error(codes.InvalidArgument, "invalid D11 permit epoch")
		}
		if err := s.d11ArmFn(parts[0], permitEpoch, parts[2]); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "D11 attestation arm: %v", err)
		}
		return &pb.SystemActionResponse{Message: "D11 attestation authority armed"}, nil
	}
	switch req.Action {
	case "cluster-unkeyed-grace-restart":
		return nil, status.Error(codes.FailedPrecondition,
			"unkeyed-grace restart is a local recovery action; run it on the node itself")

	case "cluster-rejoin":
		// #15239 (A56-01): the orchestrator node rejoin. ResetAllFailover
		// clears every RG's manual failover AND the node-global
		// kernel-upgrade election hold, synchronously — the only reset
		// producer allowed to release the hold. A per-RG
		// cluster-failover-reset:<rg> must never do this (see
		// Manager.ResetFailover).
		if s.cluster == nil {
			return nil, status.Error(codes.FailedPrecondition, "cluster not configured")
		}
		if err := s.cluster.ResetAllFailover(); err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		return &pb.SystemActionResponse{
			Message: "Cluster rejoin: failover reset for all redundancy groups (kernel-upgrade hold cleared)",
		}, nil

	case "dynamic-address-shrink-ack":
		return s.acknowledgeDynamicAddressShrink(ctx, req)

	case "security-packet-trace-start", "security-packet-trace-stop",
		"dataplane-profile-start", "dataplane-profile-stop", "dataplane-profile-reset":
		resp, err := s.handleObservabilitySystemAction(req.Action, req.Target)
		return resp, rpcStatus(err)

	case "reboot":
		slog.Warn("system reboot requested via gRPC")
		// Journal BEFORE the box goes down: the fsynced record survives the
		// reboot even though the slog.Warn journald line may not (#4108 F8).
		s.logSystemAction("reboot", ctx)
		schedulePowerAction("reboot")
		return &pb.SystemActionResponse{Message: "System going down for reboot NOW!"}, nil

	case "halt":
		slog.Warn("system halt requested via gRPC")
		s.logSystemAction("halt", ctx)
		schedulePowerAction("halt")
		return &pb.SystemActionResponse{Message: "System halting NOW!"}, nil

	case "power-off":
		slog.Warn("system power-off requested via gRPC")
		s.logSystemAction("power-off", ctx)
		schedulePowerAction("poweroff")
		return &pb.SystemActionResponse{Message: "System powering off NOW!"}, nil

	case "zeroize", "zeroize-abandon-published-records":
		abandonDDNS := req.Action == "zeroize-abandon-published-records"
		if abandonDDNS {
			slog.Warn("system zeroize (abandon-published-records) requested via gRPC")
			// Journal BEFORE the wipe (#4108 F8, #19369): record the explicit
			// local-only override distinctly from default zeroize.
			s.logSystemAction("zeroize abandon-published-records", ctx)
		} else {
			slog.Warn("system zeroize requested via gRPC")
			// Journal BEFORE the wipe: the fsynced record is durable on disk
			// before any config file is removed, so an interrupted wipe still
			// leaves an attributable trail and a remote syslog collector keeps the
			// cross-wipe record (#4108 F8). The wipe itself now removes
			// .config.journal (a completed factory reset must not hand its audit
			// log to the next tenant — #4576), superseding the earlier
			// journal-survives-zeroize belt-and-braces.
			s.logSystemAction("zeroize", ctx)
		}
		// Run the wipe through the daemon apply gate (#5281): ZeroizeFn takes the
		// same apply semaphore commit/sync serialize on and enters a terminal
		// reset generation BEFORE erasing, so a concurrent in-flight apply is
		// drained and no later commit / HA-sync / reconcile re-creates the erased
		// .configdb SSOT or re-renders the wiped secrets. The pre-#5281 handler
		// called performZeroizeWipe directly with no lifecycle coordination.
		if err := s.runZeroize(ctx, abandonDDNS); err != nil {
			// FAIL-CLOSED: a partial wipe may leave prior-tenant config/secrets
			// on disk (#4576). Surface it instead of reporting a clean factory
			// reset — the operator must know the erasure did not fully complete
			// and the device is NOT safe to re-tenant. Do NOT stop xpfd here: the
			// wipe did not finish, so stopping would strand a half-reset box (the
			// daemon has already left the reset generation, so it keeps running
			// normally until a retried zeroize succeeds). Exception (#12616): if
			// an earlier zeroize in this daemon lifetime already completed a
			// clean reset, the daemon stays in the terminal reset generation with
			// every writer fenced until it exits, and the reboot completes that
			// earlier reset.
			slog.Error("system zeroize did not fully erase config or firewall log state", "err", err)
			return nil, status.Errorf(codes.Internal,
				"zeroize incomplete: configuration or firewall log state may remain on disk: %v", err)
		}
		// The wipe fully completed. Stop xpfd so the daemon does not keep running
		// with the pre-wipe in-memory ActiveConfig and re-render the wiped
		// secrets on the next reconcile (#5281). Scheduled after a 1s grace so
		// this response reaches the client; the daemon is already in the terminal
		// reset generation, so nothing re-renders in the interim. The reboot
		// completes the factory reset.
		scheduleStopDaemon()
		if abandonDDNS {
			return &pb.SystemActionResponse{Message: "System zeroized (published dynamic-DNS records were abandoned locally without remote withdrawal). Configuration and firewall logs covered by the active configuration were erased; remote collectors and journald are outside this wipe. Reboot to complete factory reset."}, nil
		}
		return &pb.SystemActionResponse{Message: "System zeroized. Configuration and firewall logs covered by the active configuration were erased; remote collectors and journald are outside this wipe. Reboot to complete factory reset."}, nil

	case "rescue-save", "rescue-delete":
		// #8597 K47: `request system configuration rescue save|delete`, which
		// the remote dispatcher used to refuse outright.
		return s.rescueAction(req.Action)

	case "clear-config-lock":
		holder, locked := s.store.ConfigHolder()
		if !locked {
			return &pb.SystemActionResponse{Message: "No configuration lock held"}, nil
		}
		s.store.ForceExitConfigure()
		return &pb.SystemActionResponse{Message: fmt.Sprintf("Configuration lock cleared (was held by %s)", holder)}, nil

	case "clear-arp":
		out, err := runNeighFlush(ctx, "-4")
		if err != nil {
			if errors.Is(err, errNeighFlushBusy) {
				return nil, status.Error(codes.ResourceExhausted,
					"neighbor cache flush concurrency limit reached; retry shortly")
			}
			return nil, status.Errorf(codes.Internal, "flush ARP: %s", strings.TrimSpace(string(out)))
		}
		return &pb.SystemActionResponse{Message: "ARP cache cleared"}, nil

	case "clear-bridge-mac-table", "clear-ethernet-switching-table":
		return s.clearBridgeMACTableAction(req.Target)

	case "clear-interfaces-statistics":
		return &pb.SystemActionResponse{
			Message: "Interface statistics counters noted\n(kernel counters are cumulative and cannot be reset)",
		}, nil

	case "clear-ipv6-neighbors":
		out, err := runNeighFlush(ctx, "-6")
		if err != nil {
			if errors.Is(err, errNeighFlushBusy) {
				return nil, status.Error(codes.ResourceExhausted,
					"neighbor cache flush concurrency limit reached; retry shortly")
			}
			return nil, status.Errorf(codes.Internal, "flush IPv6 neighbors: %s", strings.TrimSpace(string(out)))
		}
		return &pb.SystemActionResponse{Message: "IPv6 neighbor cache cleared"}, nil

	case "clear-policy-counters":
		if s.dp == nil || !s.dp.IsLoaded() {
			return nil, status.Error(codes.Unavailable, "dataplane not loaded")
		}
		if err := s.dp.ClearPolicyCounters(); err != nil {
			return nil, dataplaneActionError(err)
		}
		return &pb.SystemActionResponse{Message: "policy hit counters cleared"}, nil

	case "clear-firewall-counters":
		if s.dp == nil || !s.dp.IsLoaded() {
			return nil, status.Error(codes.Unavailable, "dataplane not loaded")
		}
		if err := s.dp.ClearFilterCounters(); err != nil {
			return nil, dataplaneActionError(err)
		}
		// #16457: also reset the kernel lo0 named counters.
		if err := resetLo0CountersGRPC(); err != nil {
			return nil, status.Errorf(codes.Internal, "clear lo0 filter counters: %v", err)
		}
		return &pb.SystemActionResponse{Message: "Firewall filter counters cleared"}, nil

	case "clear-nat-counters":
		if s.dp == nil || !s.dp.IsLoaded() {
			return nil, status.Error(codes.Unavailable, "dataplane not loaded")
		}
		if err := s.dp.ClearNATRuleCounters(); err != nil {
			return nil, dataplaneActionError(err)
		}
		return &pb.SystemActionResponse{Message: "NAT translation statistics cleared"}, nil

	case "clear-nat-pcp":
		return s.clearNATPCPAction(req.GetTarget())
	case "nat-test-logging":
		return s.natTestLoggingAction()

	case "clear-persistent-nat":
		// Resolve the live dataplane once so the clear and the mirror update
		// describe the same published backend.
		backend := s.dpProbe()
		tableProvider, ok := backend.(interface {
			GetPersistentNAT() *dataplane.PersistentNATTable
		})
		if !ok {
			return &pb.SystemActionResponse{Message: "Persistent NAT table not available"}, nil
		}
		table := tableProvider.GetPersistentNAT()
		if table == nil {
			return &pb.SystemActionResponse{Message: "Persistent NAT table not available"}, nil
		}
		peerOrigin, peerGeneration, hasPeerGeneration, metadataErr :=
			persistentNatClearGenerationFromRequest11486(ctx, req)
		if metadataErr != nil {
			return nil, status.Errorf(codes.InvalidArgument, "persistent NAT clear generation: %v", metadataErr)
		}
		count := uint64(table.Len())
		clearOrigin := ""
		var clearGeneration uint64
		generationCapable := false
		if clearer, ok := backend.(interface {
			ClearPersistentNATLeasesWithGeneration(string, uint64) (uint64, string, uint64, error)
		}); ok {
			generationCapable = true
			var err error
			if hasPeerGeneration {
				count, clearOrigin, clearGeneration, err =
					clearer.ClearPersistentNATLeasesWithGeneration(peerOrigin, peerGeneration)
			} else {
				count, clearOrigin, clearGeneration, err =
					clearer.ClearPersistentNATLeasesWithGeneration("", 0)
			}
			if err != nil {
				return nil, status.Errorf(codes.Unavailable, "clear persistent NAT leases: %v", err)
			}
		} else {
			if hasPeerGeneration {
				return nil, status.Error(codes.Unavailable,
					"dataplane cannot honor persistent NAT clear generations")
			}
			if clearer, ok := backend.(interface {
				ClearPersistentNATLeases() (uint64, error)
			}); ok {
				var err error
				count, err = clearer.ClearPersistentNATLeases()
				if err != nil {
					return nil, status.Errorf(codes.Unavailable, "clear persistent NAT leases: %v", err)
				}
			} else {
				// The non-userspace table is itself authoritative.
				table.Clear()
			}
		}
		message := fmt.Sprintf("Cleared %d persistent NAT bindings", count)
		// A peer clear is one hop only. The forwarded SystemAction lands here
		// with the trusted marker and records the initiator's generation floor.
		if !peerForwardedFromContext(ctx) && s.cluster != nil {
			var peerResp *pb.SystemActionResponse
			var err error
			if generationCapable {
				peerResp, err = s.proxyPeerSystemActionWithPersistentNatGeneration(
					ctx, req, clearOrigin, clearGeneration)
			} else {
				peerResp, err = s.proxyPeerSystemAction(ctx, req)
			}
			if err != nil {
				message += fmt.Sprintf("; WARNING: peer persistent NAT clear failed: %v", err)
			} else if peerResp == nil {
				message += "; WARNING: peer persistent NAT clear returned no response"
			} else {
				message += "; peer: " + peerResp.Message
			}
		}
		return &pb.SystemActionResponse{Message: message}, nil

	case "ospf-clear":
		if s.frr == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "FRR manager not available")
		}
		if _, err := s.frr.ExecVtysh(ctx, "clear ip ospf process"); err != nil {
			return nil, status.Errorf(codes.Internal, "clear OSPF: %v", err)
		}
		return &pb.SystemActionResponse{Message: "OSPF process cleared"}, nil

	case "bgp-clear":
		if s.frr == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "FRR manager not available")
		}
		if _, err := s.frr.ExecVtysh(ctx, "clear bgp * soft"); err != nil {
			return nil, status.Errorf(codes.Internal, "clear BGP: %v", err)
		}
		return &pb.SystemActionResponse{Message: "BGP sessions cleared (soft reset)"}, nil

	case "ipsec-sa-clear":
		if s.ipsec == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "IPsec manager not available")
		}
		count, err := s.ipsec.TerminateAllSAs()
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Cleared %d IPsec SA(s)", count),
		}, nil

	case "dhcp-renew":
		if s.dhcp == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "DHCP manager not available")
		}
		if req.Target == "" {
			return nil, status.Errorf(codes.InvalidArgument, "dhcp-renew requires target interface")
		}
		// #15227 A43-04: resolve the operator spelling (config key,
		// ifd.unit, Linux form) through the active config to the lease
		// key the manager runs the client under. Passing req.Target raw
		// missed every Junos-spelled target with a false "no DHCP client
		// running" refusal. A nil store keeps the raw target so the
		// manager's own diagnosis stands in no-daemon builds.
		renewTarget := req.Target
		if s.store != nil {
			resolved, rerr := s.store.ActiveConfig().ResolveDHCPRenewTarget(req.Target)
			if rerr != nil {
				return nil, status.Errorf(codes.NotFound, "%v", rerr)
			}
			renewTarget = resolved
		}
		if err := s.dhcp.Renew(renewTarget); err != nil {
			return nil, status.Errorf(codes.NotFound, "%v", err)
		}
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("DHCP renewal initiated on %s", renewTarget),
		}, nil

	case "in-service-upgrade":
		if s.cluster == nil {
			return nil, status.Error(codes.Unavailable, "cluster not configured")
		}
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		handoffTimeout, err := parseUpgradeHandoffTimeout(req.GetTarget())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		drainGen, err := s.cluster.ForceSecondaryWithGen()
		if err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "ISSU: %v", err)
		}
		// Fence the drain-complete message on an OBSERVED peer takeover rather
		// than on ForceSecondary's return, which only sets desired state
		// (#5039). Bounded by the RPC ctx so an operator Ctrl-C does not hang.
		// If peer takeover is not confirmed before handoffTimeout (or cancel),
		// roll back THIS drain generation's local weight-0 pin atomically
		// (preserving pre-drain operator/transfer pins and any kernel-upgrade
		// hold, #15239/#19519) and return an error carrying the recovery
		// report so neither human nor scripted callers leave the node stranded
		// at weight 0 (#19451).
		waitCtx, cancel := context.WithTimeout(ctx, handoffTimeout)
		confirmed := s.cluster.WaitForUpgradeHandoff(waitCtx, cluster.DefaultUpgradeHandoffPoll)
		cancel()
		if !confirmed {
			rbErr := s.cluster.RollbackForcedSecondaryGen(drainGen)
			msg := strings.Join(cluster.UpgradeDrainReportWithRollback(false, rbErr), "\n")
			code := codes.DeadlineExceeded
			if rbErr != nil {
				code = codes.Internal
			} else if errors.Is(ctx.Err(), context.Canceled) {
				code = codes.Canceled
			}
			return nil, status.Error(code, msg)
		}
		return &pb.SystemActionResponse{
			Message: strings.Join(cluster.UpgradeDrainReport(true), "\n"),
		}, nil

	case "dynamic-dns-update", "dynamic-dns-check":
		// #3276: operator force-now / check-now verb. force=true (update)
		// re-asserts every owned DDNS record now; force=false (check) only
		// re-observes + publishes changed records. The handler honors the
		// per-RG owner gate (no-op + clear message on the backup).
		if s.surfaceADDNSForceFn == nil {
			return nil, status.Error(codes.Unavailable, "dynamic-dns: DDNS engine not running")
		}
		_, msg := s.surfaceADDNSForceFn(req.Action == "dynamic-dns-update")
		return &pb.SystemActionResponse{Message: msg}, nil

	case "flow-export-test":
		// #19588: emit a synthetic IPFIX/NetFlow v9 test template + record to
		// all configured collectors, matching local CLI `request services
		// flow-monitoring test-export`.
		if s.flowExportTestFn == nil {
			return &pb.SystemActionResponse{Message: "No flow export collectors configured"}, nil
		}
		results, err := s.flowExportTestFn()
		if err != nil {
			return nil, status.Errorf(codes.Internal, "flow test-export: %v", err)
		}
		if len(results) == 0 {
			return &pb.SystemActionResponse{Message: "No flow export collectors configured"}, nil
		}
		lines := make([]string, 0, len(results))
		for _, r := range results {
			lines = append(lines, flowexport.FormatTestExportResultLine(r))
		}
		return &pb.SystemActionResponse{Message: strings.Join(lines, "\n")}, nil

	default:
		// All cluster-failover actions (plain RG / targeted RG / data / reset /
		// force-primary) share ONE strict grammar with the two CLIs and the fabric
		// interceptor (pkg/clusterfailover). Parsing here rejects a malformed
		// selector, an empty/duplicate/trailing node suffix, or an out-of-range
		// node with InvalidArgument BEFORE any cluster call or peer dial — the old
		// per-form ad-hoc parsing let `cluster-failover:1:node` (empty suffix)
		// fall through to an untargeted ManualFailover (#5810, #5851).
		if clusterfailover.IsFailoverAction(req.Action) {
			if s.cluster == nil {
				return nil, status.Error(codes.Unavailable, "cluster not configured")
			}
			op, err := clusterfailover.ParseAction(req.Action)
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "%v", err)
			}
			// #8629: converted at the boundary; see rpcStatus.
			resp, err := s.executeClusterFailover(ctx, req, op)
			return resp, rpcStatus(err)
		}
		if strings.HasPrefix(req.Action, "userspace-inject:") {
			provider, err := s.userspaceDataplaneControl()
			if err != nil {
				return nil, status.Error(codes.Unavailable, err.Error())
			}
			rest := strings.TrimPrefix(req.Action, "userspace-inject:")
			parts := strings.SplitN(rest, ":", 2)
			if len(parts) != 2 {
				return nil, status.Error(codes.InvalidArgument, "usage: userspace-inject:<slot>:<mode>")
			}
			slot, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid userspace slot: %s", parts[0])
			}
			mode := parts[1]
			statusNow, err := provider.Status()
			if err != nil {
				return nil, status.Errorf(codes.Unavailable, "userspace status: %v", err)
			}
			extra, err := dpuserspace.DecodeInjectPacketTarget(req.Target)
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			injectReq, err := dpuserspace.BuildInjectPacketRequest(uint32(slot), mode, extra, statusNow)
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			statusAfter, err := provider.InjectPacket(injectReq)
			if err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "userspace inject: %v", err)
			}
			msg := dpformat.FormatStatusSummary(statusAfter) + "\n" + dpformat.FormatBindings(statusAfter)
			return &pb.SystemActionResponse{Message: msg}, nil
		}
		if strings.HasPrefix(req.Action, "userspace-forwarding:") {
			provider, err := s.userspaceDataplaneControl()
			if err != nil {
				return nil, status.Error(codes.Unavailable, err.Error())
			}
			armed, err := dpuserspace.ParseForwardingCommand([]string{"forwarding", strings.TrimPrefix(req.Action, "userspace-forwarding:")})
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			statusAfter, err := provider.SetForwardingArmed(armed)
			if err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "userspace forwarding control: %v", err)
			}
			msg := dpformat.FormatStatusSummary(statusAfter) + "\n" + dpformat.FormatBindings(statusAfter)
			return &pb.SystemActionResponse{Message: msg}, nil
		}
		if strings.HasPrefix(req.Action, "userspace-queue:") {
			provider, err := s.userspaceDataplaneControl()
			if err != nil {
				return nil, status.Error(codes.Unavailable, err.Error())
			}
			rest := strings.TrimPrefix(req.Action, "userspace-queue:")
			parts := strings.SplitN(rest, ":", 2)
			if len(parts) != 2 {
				return nil, status.Error(codes.InvalidArgument, "usage: userspace-queue:<queue>:<register|unregister|arm|disarm>")
			}
			queueID, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid userspace queue: %s", parts[0])
			}
			registered, armed, err := dpuserspace.ParseRegistrationOperation(parts[1])
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			statusAfter, err := provider.SetQueueState(uint32(queueID), registered, armed)
			if err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "userspace queue control: %v", err)
			}
			msg := dpformat.FormatStatusSummary(statusAfter) + "\n" + dpformat.FormatBindings(statusAfter)
			return &pb.SystemActionResponse{Message: msg}, nil
		}
		if strings.HasPrefix(req.Action, "userspace-binding:") {
			provider, err := s.userspaceDataplaneControl()
			if err != nil {
				return nil, status.Error(codes.Unavailable, err.Error())
			}
			rest := strings.TrimPrefix(req.Action, "userspace-binding:")
			parts := strings.SplitN(rest, ":", 2)
			if len(parts) != 2 {
				return nil, status.Error(codes.InvalidArgument, "usage: userspace-binding:<slot>:<register|unregister|arm|disarm>")
			}
			slot, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid userspace slot: %s", parts[0])
			}
			if slot < 0 || slot >= int(dataplane.BindingSlotMapMaxEntries) {
				return nil, status.Errorf(codes.InvalidArgument,
					"userspace slot %d out of range [0, %d)", slot, dataplane.BindingSlotMapMaxEntries)
			}
			registered, armed, err := dpuserspace.ParseRegistrationOperation(parts[1])
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			statusAfter, err := provider.SetBindingState(uint32(slot), registered, armed)
			if err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "userspace binding control: %v", err)
			}
			msg := dpformat.FormatStatusSummary(statusAfter) + "\n" + dpformat.FormatBindings(statusAfter)
			return &pb.SystemActionResponse{Message: msg}, nil
		}
		return nil, status.Errorf(codes.InvalidArgument, "unknown action: %s", req.Action)
	}
}

// executeClusterFailover runs a parsed, validated cluster-failover op. The
// shared grammar (pkg/clusterfailover) has already rejected malformed input, an
// out-of-range node, and empty/duplicate/trailing suffixes, so no branch here
// re-validates the action string — they only ROUTE (local execution vs. peer
// proxy). Because both CLIs, this loopback handler, and the fabric interceptor
// share that one parser, any form reaching this method is one all layers agree
// is well-formed; the fabric allowlist denies local-only forms and this handler
// explicitly refuses force-primary, never by a divergent parse.
func (s *Server) executeClusterFailover(ctx context.Context, req *pb.SystemActionRequest, op clusterfailover.Op) (*pb.SystemActionResponse, error) {
	switch op.Kind {
	case clusterfailover.KindForcePrimary:
		return nil, status.Error(codes.FailedPrecondition,
			"force-primary is a local recovery action; run it on the node itself")

	case clusterfailover.KindReset:
		if err := s.cluster.ResetFailover(op.RG); err != nil {
			return nil, status.Errorf(codes.NotFound, "%v", err)
		}
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Failover reset for redundancy group %d", op.RG),
		}, nil

	case clusterfailover.KindDataFailover:
		targetNode := op.Node
		if targetNode != s.cluster.NodeID() {
			if peerForwardedFromContext(ctx) {
				return nil, status.Errorf(codes.FailedPrecondition, "forwarded cluster failover target node %d is not local", targetNode)
			}
			return s.proxyClusterFailover(ctx, req, op)
		}
		dataRGs := s.cluster.DataGroupIDs()
		if len(dataRGs) == 0 {
			return nil, status.Error(codes.FailedPrecondition, "no data redundancy groups configured")
		}
		moveRGs := make([]int, 0, len(dataRGs))
		for _, rgID := range dataRGs {
			if !s.cluster.IsLocalPrimary(rgID) {
				moveRGs = append(moveRGs, rgID)
			}
		}
		if len(moveRGs) == 0 {
			return &pb.SystemActionResponse{
				Message: fmt.Sprintf("All data redundancy groups are already primary on node %d", targetNode),
			}, nil
		}
		if len(moveRGs) == 1 {
			if err := s.cluster.RequestPeerFailover(moveRGs[0]); err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
			}
		} else {
			if err := s.cluster.RequestPeerFailoverBatch(moveRGs); err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
			}
		}
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Manual failover completed for data redundancy groups %v (transfer committed)", moveRGs),
		}, nil

	case clusterfailover.KindRGFailoverNode:
		targetNode := op.Node
		if targetNode != s.cluster.NodeID() {
			if peerForwardedFromContext(ctx) {
				return nil, status.Errorf(codes.FailedPrecondition, "forwarded cluster failover target node %d is not local", targetNode)
			}
			if req.GetTarget() != "" {
				return nil, status.Error(codes.InvalidArgument, "dual-active coordination target is only valid on peer-forwarded cluster failover requests")
			}
			return s.proxyClusterFailover(ctx, req, op)
		}
		// Target is local — handle #19029 coordinated dual-active directives
		// on forwarded requests, or legacy/plain targeted failover when Target
		// is empty.
		if req.GetTarget() != "" {
			if !peerForwardedFromContext(ctx) {
				return nil, status.Error(codes.InvalidArgument, "dual-active coordination target is only valid on peer-forwarded cluster failover requests")
			}
			if op.RG <= 0 {
				return nil, status.Errorf(codes.InvalidArgument, "dual-active coordination is only valid for data redundancy groups (got %d)", op.RG)
			}
			coordKind, coordToken, err := clusterfailover.ParseDualActiveTarget(req.GetTarget())
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "%v", err)
			}
			switch coordKind {
			case clusterfailover.DualActiveCoordPin:
				token, pinned, err := s.cluster.PinDualActiveTakeoverPrimary(op.RG)
				if err != nil {
					return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
				}
				if pinned {
					return &pb.SystemActionResponse{
						Message: clusterfailover.DualActivePinnedReply(op.RG, targetNode, token),
					}, nil
				}
				// Already yielded before locking: fall through to normal
				// RequestPeerFailover below instead of returning bare "already primary".
			case clusterfailover.DualActiveCoordConfirm:
				if err := s.cluster.ConfirmDualActiveTakeoverPrimary(op.RG, coordToken); err != nil {
					return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
				}
				return &pb.SystemActionResponse{
					Message: clusterfailover.DualActiveConfirmedReply(op.RG, targetNode, coordToken),
				}, nil
			case clusterfailover.DualActiveCoordRelease:
				s.cluster.ReleaseDualActiveTakeoverPrimary(op.RG, coordToken)
				return &pb.SystemActionResponse{
					Message: clusterfailover.DualActiveReleasedReply(op.RG, targetNode, coordToken),
				}, nil
			}
		} else if s.cluster.IsLocalPrimary(op.RG) {
			return &pb.SystemActionResponse{
				Message: fmt.Sprintf("Redundancy group %d is already primary on node %d", op.RG, targetNode),
			}, nil
		}
		// Ask peer to transfer out so we can take primary.
		if err := s.cluster.RequestPeerFailover(op.RG); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Manual failover completed for redundancy group %d (transfer committed)", op.RG),
		}, nil

	case clusterfailover.KindRGFailover:
		// #18559: on the owner of a data RG with a live peer, the untargeted
		// form runs the make-before-break transfer to the peer (the peer
		// pre-activates before this node demotes) instead of the local
		// resign, which the peer only noticed on its next heartbeat. A
		// request the peer forwarded to us is never re-proxied.
		if !peerForwardedFromContext(ctx) {
			if resp, err, done := s.untargetedPeerTransfer(ctx, op); done {
				return resp, err
			}
		}
		outcome, err := s.cluster.ManualFailover(op.RG)
		if err != nil {
			return nil, status.Errorf(codes.NotFound, "%v", err)
		}
		// #8000: a supersede is not an error — a concurrent `reset` is the
		// operator's newer intent — but reporting it as "triggered" tells them
		// a failover happened when none did.
		if outcome == cluster.FailoverSuperseded {
			return &pb.SystemActionResponse{
				Message: fmt.Sprintf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed", op.RG),
			}, nil
		}
		return &pb.SystemActionResponse{
			Message: clusterfailover.LocalResignMessage(op.RG, ""),
		}, nil
	}
	// ParseAction only yields the five kinds above; defensive fallthrough.
	return nil, status.Errorf(codes.InvalidArgument, "unknown action: %s", req.Action)
}

// dataplaneActionError maps a dataplane clear/mutate failure to a gRPC
// status.
//
// #2114/#6743-F3: the daemon's live indirection answers
// dataplane.ErrNotPublished when its cell is empty AT CALL TIME, which is
// exactly the condition the `dp == nil || !dp.IsLoaded()` pre-check above
// reports as codes.Unavailable. A clear that races a setDataplane(nil)
// passes the pre-check and then fails inside the forwarder, so without
// this mapping the identical operator-visible condition is reported as
// codes.Internal — a server fault — purely because of when the cell
// cleared. Anything else is a genuine backend failure and stays Internal.
//
// Codex PR #6743 r7: that last sentence is about the MAPPING, not about
// backend coverage — it holds for every failure that actually reaches here.
// Some do not: pkg/dataplane/maps_nat.go's ClearNATRuleCounters discards
// every per-entry Update error and returns nil, so a partial clear is
// reported as success and never gets a code at all. That is pre-existing on
// master, is not part of #2114's publication contract, and is deliberately
// out of scope for this PR — recorded here so the sentence above is not
// read as a claim that every backend failure is surfaced.
func dataplaneActionError(err error) error {
	if errors.Is(err, dataplane.ErrNotPublished) {
		return status.Error(codes.Unavailable, "dataplane not loaded")
	}
	return status.Errorf(codes.Internal, "%v", err)
}
