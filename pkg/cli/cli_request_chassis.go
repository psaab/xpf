package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	dpformat "github.com/psaab/xpf/pkg/dataplane/userspace/format"
	"github.com/psaab/xpf/pkg/osident"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *CLI) handleRequestChassis(args []string) error {
	if len(args) == 0 || args[0] != "cluster" {
		fmt.Println("request chassis:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["chassis"].Children))
		return nil
	}
	args = args[1:] // consume "cluster"
	if len(args) == 0 {
		fmt.Println("request chassis cluster:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["chassis"].Children["cluster"].Children))
		return nil
	}
	switch args[0] {
	case "failover":
		return c.handleRequestChassisClusterFailover(args[1:])
	case "unkeyed-grace":
		return c.handleRequestChassisClusterUnkeyedGrace(args[1:])
	case "data-plane":
		return c.handleRequestChassisClusterDataPlane(args[1:])
	default:
		fmt.Println("request chassis cluster:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["chassis"].Children["cluster"].Children))
		return nil
	}
}

func (c *CLI) handleRequestChassisClusterUnkeyedGrace(args []string) error {
	if len(args) == 0 {
		fmt.Println("request chassis cluster unkeyed-grace:")
		writeCompletionHelp(os.Stdout,
			treeHelpCandidates(operationalTree["request"].Children["chassis"].Children["cluster"].Children["unkeyed-grace"].Children))
		return nil
	}
	if len(args) != 1 || args[0] != "restart" {
		return fmt.Errorf("usage: request chassis cluster unkeyed-grace restart")
	}
	if c.cluster == nil {
		return fmt.Errorf("cluster not configured")
	}

	operator := osident.Current().String()
	cutoff, err := c.cluster.RestartUnkeyedAuthorityGrace(operator)
	if err != nil {
		return err
	}
	fmt.Printf("Unkeyed authority grace restarted by operator %s on node %d; cutoff %s\n",
		operator, c.cluster.NodeID(), cutoff.Format(time.RFC3339Nano))
	return nil
}

func (c *CLI) handleRequestChassisClusterFailover(args []string) error {
	// One strict grammar, shared with the remote CLI and the gRPC handler
	// (pkg/clusterfailover). Parse BEFORE the nil-cluster / routing decision so
	// a malformed selector or out-of-range node is rejected without any cluster
	// call or peer dial — the old per-form gates degraded a misspelled/missing
	// `node` selector into an untargeted ManualFailover (#5810).
	op, err := clusterfailover.ParseCommand(args)
	if err != nil {
		return err
	}
	if c.cluster == nil {
		return fmt.Errorf("cluster not configured")
	}

	switch op.Kind {
	case clusterfailover.KindForcePrimary:
		return c.cluster.ForcePrimaryRecovery(op.RG, osident.Current().String())

	case clusterfailover.KindReset:
		if err := c.cluster.ResetFailover(op.RG); err != nil {
			return err
		}
		fmt.Printf("Failover reset for redundancy group %d\n", op.RG)
		return nil

	case clusterfailover.KindDataFailover:
		targetNode := op.Node
		if targetNode != c.cluster.NodeID() {
			if err := c.cluster.CrossNodeFabricClockError(targetNode); err != nil { // #18585
				return err
			}
			message, err := c.requestPeerSystemAction(context.Background(), op.Action())
			if err != nil {
				return err
			}
			fmt.Println(message)
			return nil
		}
		dataRGs := c.cluster.DataGroupIDs()
		if len(dataRGs) == 0 {
			return fmt.Errorf("no data redundancy groups configured")
		}
		moveRGs := make([]int, 0, len(dataRGs))
		for _, rgID := range dataRGs {
			if !c.cluster.IsLocalPrimary(rgID) {
				moveRGs = append(moveRGs, rgID)
			}
		}
		if len(moveRGs) == 0 {
			fmt.Printf("All data redundancy groups are already primary on node %d\n", targetNode)
			return nil
		}
		if len(moveRGs) == 1 {
			if err := c.cluster.RequestPeerFailover(moveRGs[0]); err != nil {
				return err
			}
		} else {
			if err := c.cluster.RequestPeerFailoverBatch(moveRGs); err != nil {
				return err
			}
		}
		fmt.Printf("Manual failover completed for data redundancy groups %v (transfer committed)\n", moveRGs)
		return nil

	case clusterfailover.KindRGFailoverNode:
		if op.Node == c.cluster.NodeID() {
			if c.cluster.IsLocalPrimary(op.RG) {
				fmt.Printf("Redundancy group %d is already primary on node %d\n", op.RG, op.Node)
				return nil
			}
			if err := c.cluster.RequestPeerFailover(op.RG); err != nil {
				return err
			}
			fmt.Printf("Manual failover completed for redundancy group %d (transfer committed)\n", op.RG)
			return nil
		}
		if err := c.cluster.CrossNodeFabricClockError(op.Node); err != nil { // #18585
			return err
		}
		message, err := c.requestPeerSystemAction(context.Background(), op.Action())
		if err != nil {
			return err
		}
		fmt.Println(message)
		return nil

	case clusterfailover.KindRGFailover:
		// #18559: on the owner of a data RG with a live peer, run the
		// make-before-break transfer to the peer instead of the local
		// resign. Same rule as the gRPC handler (untargetedPeerTransfer).
		if message, err, done := c.untargetedPeerTransfer(op); done {
			if err != nil {
				return err
			}
			fmt.Println(message)
			return nil
		}
		outcome, err := c.cluster.ManualFailover(op.RG)
		if err != nil {
			return err
		}
		// #8000: see the gRPC twin — a supersede must not read as "triggered".
		if outcome == cluster.FailoverSuperseded {
			fmt.Printf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed\n", op.RG)
			return nil
		}
		fmt.Println(clusterfailover.LocalResignMessage(op.RG, ""))
		return nil
	}

	// ParseCommand only returns the five kinds above; this is unreachable.
	return fmt.Errorf("%s", clusterfailover.CommandUsage)
}

// untargetedPeerTransfer is the in-process CLI twin of the gRPC handler's
// (#18559): an untargeted RG failover on the RG's owner runs as the
// node-targeted transfer to the peer, under the same decision and outcome
// rules (clusterfailover.UntargetedPeerTransfer). done=false means the form
// did not qualify (RG0, a non-owner, a dead peer) and the caller runs the
// plain local resign. When done is true message/err is the result, including
// every local resign this path derives (dual-active, never reached), fenced
// to the ownership epoch captured before sending. The in-process CLI has no
// caller context to cancel.
func (c *CLI) untargetedPeerTransfer(op clusterfailover.Op) (message string, err error, done bool) {
	localPrimary, epoch := c.cluster.LocalMastershipSnapshot(op.RG)
	target, ok := clusterfailover.UntargetedPeerTransfer(op, c.cluster.NodeID(), localPrimary, c.cluster.PeerAlive())
	if !ok {
		return "", nil, false
	}
	slog.Info("cluster failover: running the untargeted failover on the owner as a make-before-break transfer to the peer",
		"rg", op.RG, "target_node", target.Node, "epoch", epoch)
	sent, reconciled := false, false
	if err = c.cluster.CrossNodeFabricClockError(target.Node); err == nil { // #18585
		message, err, sent, reconciled = c.requestPeerSystemActionWithTargetSent(
			context.Background(), target.Action(), clusterfailover.DualActivePinTarget, "", 0, true)
		if reconciled {
			// A proxy deadline reconciled from this node's CACHED view of
			// the peer (#15081/#16432/#19033) is returned as the targeted
			// form returns it, and never authorizes a resign (review N1).
			// When this node is still primary, peerclient.Reconcile returns
			// codes.Unknown rather than OK (#19033).
			slog.Info("cluster failover: the untargeted transfer's deadline was reconciled from the heartbeat view; returning that outcome, not resigning",
				"rg", op.RG, "target_node", target.Node, "err", err, "reply", message)
			return message, err, true
		}
		if err == nil {
			primaryNow, epochNow := c.cluster.LocalMastershipSnapshot(op.RG)
			token, pinned := clusterfailover.ParseDualActivePinnedReply(message, op.RG, target.Node)
			switch {
			case !primaryNow:
				if pinned {
					// #19029: this node left primary while Phase 1 pinned the
					// peer. Release the unconfirmed pin and never leak the
					// internal "(dual-active hold pinned: N)" wire token.
					c.releaseDualActivePeerHold(target, token)
					msg, err := c.untargetedNoLongerPrimaryReply(op.RG, target.Node)
					return msg, err, true
				}
				return message, nil, true // the committed transfer demoted this node
			case epochNow != epoch:
				if pinned {
					c.releaseDualActivePeerHold(target, token)
				}
				slog.Warn("cluster failover: ownership changed during the untargeted transfer (primary again at a newer epoch); not resigning",
					"rg", op.RG, "target_node", target.Node, "epoch", epoch, "epoch_now", epochNow, "reply", message)
				return "", status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, target.Node, message)), true
			default:
				if !pinned {
					// #19029: never resign locally on a bare "already primary"
					// reply (e.g. a legacy peer during rolling upgrade).
					slog.Warn("cluster failover: peer answered success while this node is still primary without confirming a dual-active hold; not resigning (#19029)",
						"rg", op.RG, "target_node", target.Node, "reply", message)
					return "", status.Error(codes.FailedPrecondition,
						clusterfailover.UntargetedDualActiveUnconfirmedMessage(op.RG, target.Node, message)), true
				}
				slog.Info("cluster failover: peer pinned dual-active primaryship; confirming before fenced resign (#19029)",
					"rg", op.RG, "target_node", target.Node, "token", token)
				message, err = c.untargetedCoordinatedDualActiveResign(op, target, epoch, token)
				return message, err, true
			}
		}
	}
	if !sent {
		slog.Info("cluster failover: the transfer request never reached the peer; falling back to the local resign (the peer claims the group on its next heartbeat)",
			"rg", op.RG, "target_node", target.Node, "reason", err)
		message, err = c.untargetedFencedResign(op, target.Node, epoch, clusterfailover.ResignNoteUnreachable)
		return message, err, true
	}
	slog.Warn("cluster failover: the peer did not complete the transfer; not resigning locally",
		"rg", op.RG, "target_node", target.Node, "err", err)
	return "", untargetedTransferError18559(op.RG, target.Node, err), true
}

// untargetedFencedResign is the gRPC handler's twin: the local resign the
// untargeted transfer path derives, only while this node is still primary at
// the epoch captured before the transfer. No longer primary at all replies OK
// when the peer reports primary, or codes.Unknown when no node reports primary
// yet (#19033); primary again at a newer epoch is reported (codes.Aborted).
func (c *CLI) untargetedFencedResign(op clusterfailover.Op, targetNode int, epoch uint64, note string) (string, error) {
	outcome, err := c.cluster.ManualFailoverIfMastership(op.RG, epoch)
	if errors.Is(err, cluster.ErrNoLongerPrimary) {
		slog.Info("cluster failover: the group already left this node during the untargeted request; nothing to resign",
			"rg", op.RG, "target_node", targetNode, "err", err)
		return c.untargetedNoLongerPrimaryReply(op.RG, targetNode)
	}
	if errors.Is(err, cluster.ErrMastershipChanged) {
		return "", status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, targetNode, ""))
	}
	if errors.Is(err, cluster.ErrDualActiveHoldActive) {
		return "", status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	if err != nil {
		return "", err
	}
	if outcome == cluster.FailoverSuperseded {
		return fmt.Sprintf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed", op.RG), nil
	}
	return clusterfailover.LocalResignMessage(op.RG, note), nil
}

func (c *CLI) untargetedNoLongerPrimaryReply(rg, targetNode int) (string, error) {
	// #19169: the reply needs only the state, so no transfer-readiness
	// callback (routing discovery, then FRR) runs before it.
	state := "not primary"
	if st, known := c.cluster.LocalGroupState(rg); known {
		state = st.String()
	}
	owner := -1
	if c.cluster.IsPeerPrimary(rg) {
		owner = targetNode
	}
	msg := clusterfailover.UntargetedNoLongerPrimaryMessage(rg, state, owner)
	if owner < 0 {
		// #19033: no node reports primary yet (ownerless / mid-election).
		// Return codes.Unknown so a status-checking client does not read
		// OK as "moved".
		return "", status.Error(codes.Unknown, msg)
	}
	return msg, nil
}

// untargetedCoordinatedDualActiveResign is the in-process CLI twin of the gRPC
// handler's Phase 2 dual-active handoff (#19029): confirms under the peer's
// cluster lock that the peer still holds primaryship under token AFTER the
// local pre-hook barrier and BEFORE demoting. Any confirmation failure or
// local-hold conflict aborts without demoting and best-effort releases token.
func (c *CLI) untargetedCoordinatedDualActiveResign(op, target clusterfailover.Op, epoch, token uint64) (string, error) {
	var confirmErr error
	confirmed := false
	confirm := func() error {
		if err := c.cluster.CrossNodeFabricClockError(target.Node); err != nil {
			confirmErr = status.Error(codes.FailedPrecondition,
				clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
			return confirmErr
		}
		// #19029: cap the Phase 2 confirm RPC strictly below half of the
		// peer's hold grace (DualActiveConfirmBudget, <= 3s) instead of
		// inheriting the 46s proxy failover budget.
		confirmCtx, cancelConfirm := context.WithTimeout(context.Background(), c.cluster.DualActiveConfirmBudget())
		defer cancelConfirm()
		confirmMsg, err, _, _ := c.requestPeerSystemActionWithTargetSent(
			confirmCtx, target.Action(), clusterfailover.DualActiveConfirmTarget(token), "", 0, false)
		if err != nil {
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
		if !clusterfailover.ParseDualActiveConfirmedReply(confirmMsg, op.RG, target.Node, token) {
			confirmErr = status.Error(codes.FailedPrecondition,
				clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node,
					fmt.Sprintf("unexpected confirmation reply %q", confirmMsg)))
			return confirmErr
		}
		confirmed = true
		return nil
	}
	outcome, err := c.cluster.ManualFailoverIfMastershipWithConfirm(op.RG, epoch, confirm)
	if confirmErr != nil {
		c.releaseDualActivePeerHold(target, token)
		return "", confirmErr
	}
	if errors.Is(err, cluster.ErrDualActiveConfirmBudgetExceeded) {
		c.releaseDualActivePeerHold(target, token)
		return "", status.Error(codes.DeadlineExceeded,
			clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
	}
	if errors.Is(err, cluster.ErrNoLongerPrimary) {
		st, known := c.cluster.LocalGroupState(op.RG)
		if !confirmed || !known || st != cluster.StateSecondaryHold {
			c.releaseDualActivePeerHold(target, token)
		}
		slog.Info("cluster failover: the group already left this node during the untargeted request; nothing to resign",
			"rg", op.RG, "target_node", target.Node, "err", err)
		return c.untargetedNoLongerPrimaryReply(op.RG, target.Node)
	}
	if errors.Is(err, cluster.ErrMastershipChanged) {
		c.releaseDualActivePeerHold(target, token)
		return "", status.Error(codes.Aborted, clusterfailover.UntargetedSupersededMessage(op.RG, target.Node, ""))
	}
	if errors.Is(err, cluster.ErrDualActiveHoldActive) {
		c.releaseDualActivePeerHold(target, token)
		return "", status.Error(codes.FailedPrecondition,
			clusterfailover.UntargetedDualActiveConfirmFailedMessage(op.RG, target.Node, err.Error()))
	}
	if err != nil {
		c.releaseDualActivePeerHold(target, token)
		return "", err
	}
	if outcome == cluster.FailoverSuperseded {
		c.releaseDualActivePeerHold(target, token)
		return fmt.Sprintf("Manual failover for redundancy group %d was superseded by a concurrent reset; no failover performed", op.RG), nil
	}
	return clusterfailover.LocalResignMessage(op.RG, clusterfailover.ResignNoteDualActive), nil
}

func (c *CLI) releaseDualActivePeerHold(target clusterfailover.Op, token uint64) {
	if token == 0 {
		return
	}
	releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err, _, _ := c.requestPeerSystemActionWithTargetSent(
		releaseCtx, target.Action(), clusterfailover.DualActiveReleaseTarget(token), "", 0, false)
	if err != nil {
		slog.Debug("cluster failover: best-effort release of peer dual-active hold failed; bounded grace remains as fallback",
			"rg", target.RG, "target_node", target.Node, "token", token, "err", err)
	}
}

// untargetedTransferError18559 names the transfer in a failure the peer
// returned and keeps its gRPC code; codes.Unknown passes through verbatim.
// Same text as the gRPC handler's twin (clusterfailover.UntargetedTransferRefusal).
func untargetedTransferError18559(rg, targetNode int, err error) error {
	st := status.Convert(err)
	if st.Code() == codes.Unknown {
		return st.Err()
	}
	class := clusterfailover.ClassifyRefusal(st.Code().String(), st.Message())
	return status.Error(st.Code(), clusterfailover.UntargetedTransferRefusal(rg, targetNode, class, st.Message()))
}

func (c *CLI) handleRequestChassisClusterDataPlane(args []string) error {
	if len(args) == 0 || args[0] != "userspace" {
		fmt.Println("request chassis cluster data-plane:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["chassis"].Children["cluster"].Children["data-plane"].Children))
		return nil
	}
	provider, err := c.userspaceDataplaneControl()
	if err != nil {
		return err
	}
	args = args[1:]

	var status dpuserspace.ProcessStatus
	switch {
	case len(args) > 0 && args[0] == "inject-packet":
		slot, mode, extra, err := dpuserspace.ParseInjectPacketCommand(args)
		if err != nil {
			return err
		}
		status, err = provider.Status()
		if err != nil {
			return err
		}
		req, err := dpuserspace.BuildInjectPacketRequest(slot, mode, extra, status)
		if err != nil {
			return err
		}
		status, err = provider.InjectPacket(req)
		if err != nil {
			return err
		}
	case len(args) > 0 && args[0] == "forwarding":
		armed, err := dpuserspace.ParseForwardingCommand(args)
		if err != nil {
			return err
		}
		status, err = provider.SetForwardingArmed(armed)
		if err != nil {
			return err
		}
	case len(args) > 0 && args[0] == "queue":
		queueID, registered, armed, err := dpuserspace.ParseQueueCommand(args)
		if err != nil {
			return err
		}
		status, err = provider.SetQueueState(queueID, registered, armed)
		if err != nil {
			return err
		}
	case len(args) > 0 && args[0] == "binding":
		slot, registered, armed, err := dpuserspace.ParseBindingCommand(args)
		if err != nil {
			return err
		}
		status, err = provider.SetBindingState(slot, registered, armed)
		if err != nil {
			return err
		}
	default:
		fmt.Println("request chassis cluster data-plane userspace:")
		writeCompletionHelp(os.Stdout, treeHelpCandidates(operationalTree["request"].Children["chassis"].Children["cluster"].Children["data-plane"].Children["userspace"].Children))
		return nil
	}
	fmt.Print(dpformat.FormatStatusSummary(status))
	fmt.Println()
	fmt.Print(dpformat.FormatBindings(status))
	return nil
}
