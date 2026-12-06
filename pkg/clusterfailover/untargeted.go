package clusterfailover

import (
	"fmt"
	"strconv"
	"strings"
)

// The untargeted form run on the owner (#18559).
//
// `request chassis cluster failover redundancy-group <rg>` names no target.
// It used to be Manager.ManualFailover everywhere. On the RG's OWNER that is a
// break-before-make resign: the owner demoted at once and the peer promoted on
// its next periodic heartbeat. On the loss cluster the owner's helper demoted,
// the peer elected 170-270 ms later and activated about 100 ms after that, and
// every flow the owner fabric-redirected in between died on the peer's
// fabric-ingress HA-inactive gate (71-336 ms gaps, 5-19 consecutive 10 ms
// pings, every iperf stream stalled; docs/log/18559.md). H1's planned moves
// are exactly this form.
//
// The node-targeted transfer to the peer (`... node <peer>`) moves the same RG
// make-before-break: the peer pre-activates its forwarding before it asks the
// owner to demote. So on the owner of a data RG with a live peer the
// untargeted form now always attempts that transfer. Before sending, the
// frontend records the RG's ownership epoch (Manager.LocalMastershipSnapshot:
// primary + mastership generation). Both frontends (pkg/cli, pkg/grpcapi)
// then apply the same rules to the outcome:
//
//   - The transfer committed: this node has been demoted by the transfer's
//     own #5640 fence; the peer's reply is returned.
//   - The proxy deadline was RECONCILED (#15081/#16432/#19033) from this
//     node's cached heartbeat view of the peer: that outcome is returned
//     exactly as the node-targeted form returns it, and nothing resigns.
//     When this node is still primary, peerclient.Reconcile returns
//     codes.Unknown (verify ownership before retrying) rather than OK: a
//     stale cached "peer is primary" bit neither claims the group moved nor
//     authorizes a resign.
//   - The peer ACTUALLY replied success but this node is STILL primary at
//     the SAME epoch: dual-active (#19029). A bare "already primary" answer
//     (e.g. from a legacy peer during a rolling upgrade) NEVER authorizes an
//     uncoordinated local resign: the peer could have yielded to this node's
//     heartbeat right after building that answer, leaving both nodes
//     non-primary. Instead, the untargeted transfer carries DualActivePinTarget
//     inside the signed SystemActionRequest.Target; a peer that is still
//     primary under its own cluster lock pins its primaryship against
//     dual-active yield and replies with DualActivePinnedReply(rg, node, token)
//     (and if it already yielded before locking, it executes normal
//     RequestPeerFailover instead). Only with that pin token does this node
//     run Manager.ManualFailoverIfMastershipWithConfirm, which runs the local
//     pre-hook and then sends DualActiveConfirmTarget(token) BEFORE demoting.
//     If the peer confirms under its lock that it is still primary at the same
//     mastership generation with the matching unexpired token and no local
//     failover in progress, this node demotes cleanly and replies
//     LocalResignMessage(rg, ResignNoteDualActive). If confirmation fails (or
//     the peer returned an unconfirmed legacy reply), this node does NOT
//     demote (fail-closed, zero ownerless window) and best-effort releases any
//     pin token.
//   - The peer replied success and this node is primary at a DIFFERENT
//     epoch: ownership changed during the request (a newer move or an
//     automatic election). No resign; codes.Aborted
//     (UntargetedSupersededMessage).
//   - A derived local resign finds this node NO LONGER primary (the group
//     already left while the request ran): nothing resigns. When the peer
//     reports primary, OK with UntargetedNoLongerPrimaryMessage naming the
//     owner; when no node reports primary yet (ownerless / mid-election),
//     codes.Unknown (#19033) with the verify-before-retry text so a
//     status-checking client does not read OK as "moved".
//   - The request never reached the peer: the #18585 cross-node clock refusal
//     stopped it before any fabric RPC, or NO fabric address accepted a TCP
//     connection (peerclient.ProbeFabricTCP, the one transport-absence test
//     both dialers use). Nothing happened anywhere, so the frontend runs the
//     epoch-fenced local resign, replies LocalResignMessage(rg,
//     ResignNoteUnreachable) and logs the reason; the peer claims the RG on
//     its next heartbeat, as it always did.
//   - The caller's context ended before a local resign would run: its context
//     error is returned and nothing resigns. (This covers every local resign
//     the transfer path derives; RG0, a non-owner and a dead peer keep the
//     context-free resign master always ran.)
//   - The peer answered anything else, at any stage (an Unauthenticated or
//     slow probe after the connection was accepted, a not-takeover-ready
//     refusal, an RPC error, an unknown proxied outcome, a failure after this
//     node's applied-ACK): the error is returned and nothing resigns on top
//     of it. Resigning to a peer that will not promote strands the RG (the
//     #18731 class); an unknown outcome may still commit (#15081/#16432); a
//     post-ACK failure is restored by its abort or the #5079 lease.

// Reply notes appended to the local-resign text when the untargeted form on
// an owner did not run the transfer, so the operator, H1 and the soak can tell
// it from both the transfer ("... (transfer committed)") and the plain
// pre-#18559 / non-owner reply ("Manual failover triggered for redundancy
// group N").
const (
	// ResignNoteUnreachable: no fabric address accepted a connection, or
	// the #18585 clock refusal; the break-before-make resign ran.
	ResignNoteUnreachable = "peer unreachable; resigned locally, break-before-make"
	// ResignNoteDualActive: the peer also claims the RG; resigning here
	// ends the dual-active state.
	ResignNoteDualActive = "the peer is also primary; resigned locally"
)

// LocalResignMessage is the reply for a local resign of rg. With an empty
// note it is the pre-#18559 text, unchanged.
func LocalResignMessage(rg int, note string) string {
	if note == "" {
		return fmt.Sprintf("Manual failover triggered for redundancy group %d", rg)
	}
	return fmt.Sprintf("Manual failover triggered for redundancy group %d (%s)", rg, note)
}

// UntargetedPeerTransfer reports whether an untargeted redundancy-group
// failover issued on localNode must run as the node-targeted transfer to the
// peer, and returns that targeted op. It does when all of these hold:
//
//   - op is the untargeted form (KindRGFailover);
//   - the RG is a data RG (ID > 0). RG0 is config authority and owns no
//     forwarding, so there is nothing to make before the break; the
//     untargeted RG0 form stays the local resign it always was;
//   - this node is the RG's primary (localPrimary). On a node that does not
//     own the RG the form is the local resign hold and stays one;
//   - the peer is alive. Without one there is nobody to transfer to.
//
// The peer's cached role is deliberately NOT an input: a stale "peer is
// primary" heartbeat view would resign the sole owner. A peer that really is
// primary answers the transfer "already primary", and the frontend's
// epoch-fenced post-check ends the dual-active state.
//
// The peer is the other supported chassis node: the grammar only admits nodes
// 0 and 1 (SupportedNode).
func UntargetedPeerTransfer(op Op, localNode int, localPrimary, peerAlive bool) (Op, bool) {
	if op.Kind != KindRGFailover || op.RG <= 0 || !localPrimary || !peerAlive {
		return Op{}, false
	}
	if !SupportedNode(localNode) {
		return Op{}, false
	}
	return TargetedRGFailover(op.RG, 1-localNode), true
}

// UntargetedSupersededMessage is the text returned (codes.Aborted) when this
// node is primary for rg again, at a newer ownership epoch, by the time the
// untargeted command would act on the transfer's reply or resign locally.
// Ownership changed while the command ran, by a newer move or by an
// automatic election (an arm-debt yield-back, a flap); the code cannot tell
// which, so the text names neither as the cause. The group did not move and
// nothing more is done. The text leads with "ownership changed" and quotes
// the peer's reply only after it, so a reader (or H1) matching on the reply
// is not misled by a quoted "(transfer committed)".
func UntargetedSupersededMessage(rg, targetNode int, peerReply string) string {
	m := fmt.Sprintf("ownership of redundancy group %d changed during the request (a newer move or an "+
		"automatic election): this node is primary again at a newer ownership epoch, so the group did not "+
		"move and no local resign ran", rg)
	if peerReply != "" {
		m += fmt.Sprintf("; node %d had replied: %s", targetNode, peerReply)
	}
	return m + ". Check `show chassis cluster status` before retrying"
}

// UntargetedNoLongerPrimaryMessage is the reply when a local resign the
// untargeted transfer path derived finds this node no longer primary for rg:
// the group already left this node while the request ran, so nothing is
// resigned. When ownerNode >= 0 the peer reports primary and frontends return
// OK; when ownerNode < 0 no node reports primary yet (group is ownerless /
// mid-election) and frontends return codes.Unknown (#19033) so a
// status-checking client is not misled into reading OK as "moved".
// localState is this node's state now; ownerNode is the node the heartbeat
// view reports primary, or -1 when none does yet.
func UntargetedNoLongerPrimaryMessage(rg int, localState string, ownerNode int) string {
	if ownerNode >= 0 {
		return fmt.Sprintf("Redundancy group %d is no longer primary on this node (now %s); node %d reports it primary. "+
			"Nothing to resign: the group already left this node during the request", rg, localState, ownerNode)
	}
	return fmt.Sprintf("Redundancy group %d is no longer primary on this node (now %s); no node reports it primary yet "+
		"(an election is in progress). Nothing to resign: the group already left this node during the request. "+
		"Check `show chassis cluster status` before retrying", rg, localState)
}

// RefusalClass selects the next step UntargetedTransferRefusal offers.
type RefusalClass int

const (
	// RefusalTransport: the fabric RPC failed or the outcome is otherwise
	// unexplained; check the fabric path.
	RefusalTransport RefusalClass = iota
	// RefusalAuth: the peer rejected the fabric token (gRPC Unauthenticated
	// or PermissionDenied); almost always clock skew (#18585) or a key
	// mismatch.
	RefusalAuth
	// RefusalReadiness: the peer is not takeover- or transfer-ready, or lost
	// takeover readiness before the commit.
	RefusalReadiness
	// RefusalInProgress: another failover of the group is already running on
	// the peer or on this node (relayed back by the peer); wait for it, then
	// decide.
	RefusalInProgress
	// RefusalElectionHold: the peer has a node-wide election hold active
	// (kernel-upgrade candidate/fail-closed hold or #16016 unkeyed-authority /
	// recovery hold) and cannot take over any redundancy group until the hold
	// clears (#19490).
	RefusalElectionHold
)

// UntargetedTransferRefusal is the operator text for a transfer the peer
// answered but did not complete (#18559). The peer words its refusals about
// its OWN group ("local redundancy group N ..."); that is rewritten to "the
// peer's redundancy group" so the reader does not take it for this node's.
// The text ends with the next step for the failure's class.
func UntargetedTransferRefusal(rg, targetNode int, class RefusalClass, peerMessage string) string {
	msg := strings.ReplaceAll(peerMessage, "local redundancy group", "the peer's redundancy group")
	head := fmt.Sprintf("untargeted failover of redundancy group %d ran as a make-before-break transfer to node %d, "+
		"which answered: %s; this command ran no local resign. Next: ", rg, targetNode, msg)
	switch class {
	case RefusalAuth:
		return head + fmt.Sprintf("node %d rejected this node's fabric credentials, almost always clock skew "+
			"(#18585) or a control-link key mismatch: check `chronyc tracking` and the NTP "+
			"`server ... routing-instance mgmt` stanza on both nodes, then retry", targetNode)
	case RefusalReadiness:
		return head + fmt.Sprintf("on node %d, check `show chassis cluster status` (Takeover ready / Transfer "+
			"ready for redundancy group %d) and retry once it is ready. `request system software "+
			"in-service-upgrade` drains this whole node instead: it demotes EVERY redundancy group here, RG0 "+
			"included, and is safe only once node %d shows Takeover ready: yes; with a peer that is not ready "+
			"it leaves the groups owned by neither node", targetNode, rg, targetNode)
	case RefusalInProgress:
		return head + fmt.Sprintf("another failover of redundancy group %d is already running on %s. "+
			"Wait for it to finish, check `show chassis cluster status`, and retry only if the group is not "+
			"where you want it", rg, relayedHolderLabel(targetNode, peerMessage))
	case RefusalElectionHold:
		if relayedFromLocal(peerMessage) {
			localLabel := relayedHolderLabel(targetNode, peerMessage)
			return head + fmt.Sprintf("%s has an election hold active and refused to hand off redundancy group %d. "+
				"Check `show chassis cluster status` on %s, resolve the hold (for example, configure the cluster "+
				"control-link key if #16016 unkeyed-authority grace expired), then retry", localLabel, rg, localLabel)
		}
		return head + fmt.Sprintf("node %d has a node-wide election hold active and cannot take over "+
			"redundancy group %d. Check `show chassis cluster status` (and `show system kernel-upgrade` if a "+
			"kernel-upgrade hold is active) on node %d, resolve or wait for the hold to clear, then retry; do "+
			"not drain this node while node %d is held", targetNode, rg, targetNode, targetNode)
	default:
		return head + fmt.Sprintf("check the fabric path to node %d (`show chassis cluster status` monitor "+
			"failures, fab0 reachability) and retry", targetNode)
	}
}

// ClassifyRefusal picks the RefusalClass for a failure with gRPC code name
// codeName (codes.Code.String()) and text msg. Kept on strings so this
// grammar package does not depend on gRPC.
func ClassifyRefusal(codeName, msg string) RefusalClass {
	switch {
	case codeName == "Unauthenticated" || codeName == "PermissionDenied" ||
		strings.Contains(msg, "authentication failed"):
		return RefusalAuth
	case strings.Contains(msg, "failover already in progress for redundancy group"):
		// RequestPeerFailover's reservation refusal (cluster/failover.go).
		return RefusalInProgress
	case strings.Contains(msg, "kernel-upgrade election hold") ||
		strings.Contains(msg, "kernel-upgrade promotion hold") ||
		strings.Contains(msg, "election hold active") ||
		strings.Contains(msg, "unkeyed authority grace expired") ||
		strings.Contains(msg, "unkeyed-authority recovery hold"):
		// RequestPeerFailover / commit node-wide election hold refusal (#19490).
		return RefusalElectionHold
	case strings.Contains(msg, "not ready for explicit failover") || strings.Contains(msg, "not transfer-ready") ||
		strings.Contains(msg, "lost takeover readiness before transfer commit") ||
		strings.Contains(msg, "peer config stale") || strings.Contains(msg, "standby config stale"):
		return RefusalReadiness
	default:
		return RefusalTransport
	}
}

// relayedFromLocal reports whether peerMessage is a SessionSync
// failoverAckError / failoverCommitAckError relay (pkg/cluster/sync_failover.go)
// carrying THIS node's own refusal back from the peer (#19033, #19490).
// From the peer's perspective "peer" is this node (1 - targetNode).
func relayedFromLocal(peerMessage string) bool {
	return strings.Contains(peerMessage, "peer rejected failover ") ||
		strings.Contains(peerMessage, "peer failed failover ") ||
		(strings.Contains(peerMessage, "failover request for ") && strings.Contains(peerMessage, " aborted: ")) ||
		(strings.Contains(peerMessage, "failover commit for ") && strings.Contains(peerMessage, " aborted: "))
}

// relayedHolderLabel names the node holding the refusal condition (#19033,
// #19490): this node (1 - targetNode) when the peer relayed back a
// remote-failover refusal from this node, or targetNode when the peer itself
// holds the condition.
func relayedHolderLabel(targetNode int, peerMessage string) string {
	if relayedFromLocal(peerMessage) {
		if SupportedNode(targetNode) {
			return fmt.Sprintf("node %d (this node)", 1-targetNode)
		}
		return "this node"
	}
	return fmt.Sprintf("node %d", targetNode)
}

// DualActiveCoordKind identifies the peer-coordination directive carried in
// SystemActionRequest.Target for #19029 coordinated dual-active resolution.
type DualActiveCoordKind int

const (
	// DualActiveCoordNone: no coordination directive (empty Target — ordinary
	// targeted failover or a legacy peer).
	DualActiveCoordNone DualActiveCoordKind = iota
	// DualActiveCoordPin: Phase 1 — if the peer is already primary under its
	// cluster lock, pin primaryship against dual-active yield and return a
	// pin token; if it already yielded, fall through to normal RequestPeerFailover.
	DualActiveCoordPin
	// DualActiveCoordConfirm: Phase 2 — re-verify under the peer's cluster lock
	// that the peer is still primary at the same mastership generation with the
	// matching unexpired token and no local failover in progress, mark the hold
	// confirmed, and extend its grace across the caller's immediate demotion.
	DualActiveCoordConfirm
	// DualActiveCoordRelease: best-effort cleanup when the caller does not
	// demote after Phase 1 (cancel, epoch change, pre-hook failure, supersede).
	DualActiveCoordRelease
)

const (
	// DualActivePinTarget is the signed SystemActionRequest.Target directive
	// sent by untargetedPeerTransfer on Phase 1 (#19029).
	DualActivePinTarget     = "dual-active-pin"
	dualActiveConfirmPrefix = "dual-active-confirm:"
	dualActiveReleasePrefix = "dual-active-release:"
)

// DualActiveConfirmTarget builds the signed SystemActionRequest.Target value
// for Phase 2 confirmation of token.
func DualActiveConfirmTarget(token uint64) string {
	return dualActiveConfirmPrefix + strconv.FormatUint(token, 10)
}

// DualActiveReleaseTarget builds the signed SystemActionRequest.Target value
// for best-effort release of token.
func DualActiveReleaseTarget(token uint64) string {
	return dualActiveReleasePrefix + strconv.FormatUint(token, 10)
}

// ParseDualActiveTarget parses a SystemActionRequest.Target value on a
// peer-forwarded KindRGFailoverNode request. An empty string yields
// DualActiveCoordNone (legacy / uncoordinated targeted call). Any non-empty
// unrecognized or malformed directive fails closed with an error.
func ParseDualActiveTarget(target string) (DualActiveCoordKind, uint64, error) {
	if target == "" {
		return DualActiveCoordNone, 0, nil
	}
	if target == DualActivePinTarget {
		return DualActiveCoordPin, 0, nil
	}
	if raw, ok := strings.CutPrefix(target, dualActiveConfirmPrefix); ok {
		tok, err := parsePositiveToken(raw)
		if err != nil {
			return DualActiveCoordNone, 0, fmt.Errorf("invalid dual-active confirm target %q: %w", target, err)
		}
		return DualActiveCoordConfirm, tok, nil
	}
	if raw, ok := strings.CutPrefix(target, dualActiveReleasePrefix); ok {
		tok, err := parsePositiveToken(raw)
		if err != nil {
			return DualActiveCoordNone, 0, fmt.Errorf("invalid dual-active release target %q: %w", target, err)
		}
		return DualActiveCoordRelease, tok, nil
	}
	return DualActiveCoordNone, 0, fmt.Errorf("unrecognized dual-active coordination target %q", target)
}

func parsePositiveToken(s string) (uint64, error) {
	if !isDigits(s) {
		return 0, fmt.Errorf("non-numeric token %q", s)
	}
	tok, err := strconv.ParseUint(s, 10, 64)
	if err != nil || tok == 0 {
		return 0, fmt.Errorf("token must be a positive uint64: %q", s)
	}
	return tok, nil
}

// DualActivePinnedReply formats the peer's Phase 1 reply when it is already
// primary and has pinned its primaryship under token (#19029).
func DualActivePinnedReply(rg, node int, token uint64) string {
	return fmt.Sprintf("Redundancy group %d is already primary on node %d (dual-active hold pinned: %d)", rg, node, token)
}

// ParseDualActivePinnedReply extracts the pin token from a peer's Phase 1
// reply for the exact (rg, node). A bare legacy "already primary" reply
// (or a reply for another RG/node) returns (0, false).
func ParseDualActivePinnedReply(msg string, rg, node int) (uint64, bool) {
	prefix := fmt.Sprintf("Redundancy group %d is already primary on node %d (dual-active hold pinned: ", rg, node)
	rest, ok := strings.CutPrefix(msg, prefix)
	if !ok {
		return 0, false
	}
	raw, ok := strings.CutSuffix(rest, ")")
	if !ok {
		return 0, false
	}
	tok, err := parsePositiveToken(raw)
	if err != nil {
		return 0, false
	}
	return tok, true
}

// DualActiveConfirmedReply formats the peer's Phase 2 confirmation reply.
func DualActiveConfirmedReply(rg, node int, token uint64) string {
	return fmt.Sprintf("Dual-active primaryship confirmed for redundancy group %d on node %d (token: %d)", rg, node, token)
}

// ParseDualActiveConfirmedReply verifies that msg is an explicit Phase 2
// confirmation for the exact (rg, node, token).
func ParseDualActiveConfirmedReply(msg string, rg, node int, token uint64) bool {
	if token == 0 {
		return false
	}
	return msg == DualActiveConfirmedReply(rg, node, token)
}

// DualActiveReleasedReply formats the peer's release reply.
func DualActiveReleasedReply(rg, node int, token uint64) string {
	return fmt.Sprintf("Dual-active primaryship hold released for redundancy group %d on node %d (token: %d)", rg, node, token)
}

// UntargetedDualActiveUnconfirmedMessage is returned (codes.FailedPrecondition)
// when the peer answered success while this node is still primary at the same
// epoch, WITHOUT confirming a coordinated dual-active primaryship hold (for
// example, a legacy peer answering bare "already primary" during a rolling
// upgrade, #19029). This node does NOT demote to avoid an ownerless window.
func UntargetedDualActiveUnconfirmedMessage(rg, targetNode int, peerReply string) string {
	msg := fmt.Sprintf("untargeted failover of redundancy group %d saw node %d reply without confirming a coordinated "+
		"dual-active primaryship hold", rg, targetNode)
	if peerReply != "" {
		msg += fmt.Sprintf(" (node %d replied: %s)", targetNode, peerReply)
	}
	return msg + "; this command ran no local resign to avoid leaving the group ownerless (#19029). " +
		"Next: verify peer software version and `show chassis cluster status`, then retry once dual-active resolves"
}

// UntargetedDualActiveConfirmFailedMessage is returned when Phase 2 peer
// confirmation of a dual-active handoff fails (peer lost primaryship, hold
// expired/superseded, or peer became unreachable/timed out). This node does
// NOT demote (#19029).
func UntargetedDualActiveConfirmFailedMessage(rg, targetNode int, cause string) string {
	return fmt.Sprintf("untargeted failover of redundancy group %d could not confirm that node %d still holds "+
		"primaryship before resigning (%s); this command ran no local resign to avoid leaving the group ownerless "+
		"(#19029). Next: check `show chassis cluster status` on both nodes and retry", rg, targetNode, cause)
}
