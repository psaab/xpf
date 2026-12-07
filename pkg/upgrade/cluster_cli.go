package upgrade

import (
	"context"
	"fmt"
	"sort"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/cluster"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// grpcCluster is the production RollingCluster backed by the xpfd gRPC API
// on the LOCAL node. It uses the NON-INTERACTIVE SystemAction RPC for
// mutations (the documented automation path — the interactive `cli -c
// "request ... in-service-upgrade"` hard-errors in non-TTY mode, #1563)
// and the typed GetClusterHAState RPC (#17095) for every drain-predicate
// read.
//
// Before #17095 the predicates scraped `show chassis cluster
// information|status` text (22 parse/verdict functions): a present-but-
// garbled value collapsed to 0 and permitted a drain (#14991), and any
// operator-facing rewording could abort or permit a roll. The typed RPC
// carries presence explicitly, so absent / zero / malformed are distinct
// by construction. The text parsers survive ONLY as a fallback for a
// peer daemon that does not implement GetClusterHAState yet
// (codes.Unimplemented — a pre-#17095 daemon during the one-release
// skew window); they are deleted with the fallback after that window.
// A typed response is never re-judged through the text parsers, and a
// non-Unimplemented RPC error is never masked by falling back.
type grpcCluster struct {
	addr          string
	dialTimeout   time.Duration
	drainDeadline time.Duration
	// dialFn is a test seam allowing direct injection of a clusterActionClient
	// (e.g. backed by a real cluster.Manager + grpcapi handler) without needing
	// a UID-0 loopback socket (#19519). Nil in production -> g.dial().
	dialFn func() (clusterActionClient, func(), error)
}

// drainDeadlineSetter lets rolling/kernel-drain drivers forward their
// configured drain deadline to grpcCluster without breaking external
// RollingCluster fakes (#19451).
type drainDeadlineSetter interface {
	SetDrainDeadline(d time.Duration)
}

func setClusterDrainDeadline(cl RollingCluster, d time.Duration) {
	if s, ok := cl.(drainDeadlineSetter); ok && d > 0 {
		s.SetDrainDeadline(d)
	}
}

func (g *grpcCluster) SetDrainDeadline(d time.Duration) {
	if d > maxRollingUpgradeHandoffTimeout {
		d = maxRollingUpgradeHandoffTimeout
	}
	g.drainDeadline = d
}

func (g *grpcCluster) handoffTimeout() time.Duration {
	if g.drainDeadline > 0 {
		if g.drainDeadline > maxRollingUpgradeHandoffTimeout {
			return maxRollingUpgradeHandoffTimeout
		}
		return g.drainDeadline
	}
	return rollingForceSecondaryHandoffTimeout
}

// NewCLICluster returns a RollingCluster driving the SELECTED systemd unit's
// xpfd via gRPC. The name is retained for the cmd wiring; the implementation
// is the gRPC client (not the interactive `cli`).
//
// The cluster control RPCs (PeerAlive / SyncEstablished / DrainComplete /
// ForceSecondary / ResetFailover) target a single hard-coded local endpoint
// (127.0.0.1:50051). The systemd action side (stop/start/flip) honors the
// --unit selection, so a non-default --unit would cut one daemon while the
// drain predicate and ForceSecondary control ANOTHER — wrong-daemon control
// (#1983). Until a unit->endpoint mapping exists, only the default unit is
// supported; any other unit is REJECTED here at the single construction
// chokepoint so cluster RPCs can never silently target the wrong daemon
// while systemd actions hit a different one. Centralizing the guard in the
// constructor covers ALL callers (RunRolling + `xpfd upgrade kernel
// drain`/`rejoin`, which also pass --unit through) and any future caller
// automatically. --unit takes the BARE unit name (e.g. "xpfd"); the systemd
// layer appends ".service" itself (system_linux.go), so "xpfd.service" is a
// non-default spelling and is rejected.
func NewCLICluster(unit string) (RollingCluster, error) {
	if unit != "" && unit != DefaultUnit {
		return nil, fmt.Errorf("cluster control for systemd unit %q is "+
			"unsupported: the rolling/kernel upgrade control RPCs target the "+
			"default daemon at 127.0.0.1:50051, so a non-default --unit would "+
			"drive cluster failover against the WRONG daemon while systemd "+
			"actions hit %q (a per-unit control endpoint is not yet mapped; "+
			"use the default unit %q)", unit, unit, DefaultUnit)
	}
	return &grpcCluster{addr: "127.0.0.1:50051", dialTimeout: 5 * time.Second}, nil
}

func (g *grpcCluster) dial() (pb.BpfrxServiceClient, func(), error) {
	// #14581: this endpoint is the hard-coded loopback management port;
	// verify the server is privileged-owned at dial time (see authz).
	conn, err := grpc.NewClient(g.addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(authz.DialContext))
	if err != nil {
		return nil, nil, fmt.Errorf("dial xpfd gRPC %s: %w", g.addr, err)
	}
	return pb.NewBpfrxServiceClient(conn), func() { _ = conn.Close() }, nil
}

const (
	rollingForceSecondaryBarrierTimeout = 60 * time.Second
	rollingForceSecondaryRetrySlack     = 5 * time.Second
	rollingForceSecondaryHandoffTimeout = 10 * time.Second
	maxRollingUpgradeHandoffTimeout     = 10 * time.Minute
	rollingForceSecondaryDeadlineMargin = 15 * time.Second
)

// rollingForceSecondaryActionTimeoutForRGs covers ForceSecondary's sequential
// per-active-RG barrier waits, each RG's admission retry slack, and the
// observed peer-handoff wait. The production caller uses the maximum
// representable RG count: the daemon snapshots the active set only after the
// RPC begins, so a conservative bound here prevents a status read/ForceSecondary
// race from under-deadlining the action.
func rollingForceSecondaryActionTimeoutForRGs(activeRGCount int) time.Duration {
	return rollingForceSecondaryActionTimeoutForRGsWithHandoff(activeRGCount, rollingForceSecondaryHandoffTimeout)
}

func rollingForceSecondaryActionTimeoutForRGsWithHandoff(activeRGCount int, handoffTimeout time.Duration) time.Duration {
	if activeRGCount < 1 {
		activeRGCount = 1
	}
	if handoffTimeout <= 0 {
		handoffTimeout = rollingForceSecondaryHandoffTimeout
	}
	return time.Duration(activeRGCount)*
		(rollingForceSecondaryBarrierTimeout+rollingForceSecondaryRetrySlack) +
		handoffTimeout + rollingForceSecondaryDeadlineMargin
}

func (g *grpcCluster) actionCtx(action string, activeRGCount int) (context.Context, context.CancelFunc) {
	timeout := g.dialTimeout
	if action == "in-service-upgrade" {
		timeout = rollingForceSecondaryActionTimeoutForRGsWithHandoff(activeRGCount, g.handoffTimeout())
	}
	return context.WithTimeout(context.Background(), timeout)
}

func (g *grpcCluster) client() (clusterActionClient, func(), error) {
	if g.dialFn != nil {
		return g.dialFn()
	}
	return g.dial()
}

func (g *grpcCluster) systemAction(action string) error {
	return g.systemActionWithTarget(action, "")
}

func (g *grpcCluster) systemActionWithTarget(action, target string) error {
	cli, closeFn, err := g.client()
	if err != nil {
		return err
	}
	defer closeFn()
	ctx, cancel := g.actionCtx(action, config.MaxRedundancyGroups)
	defer cancel()
	_, err = cli.SystemAction(ctx, &pb.SystemActionRequest{Action: action, Target: target})
	return err
}

func (g *grpcCluster) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), g.dialTimeout)
}

// haStateClient is the slice of the gRPC client the HA-state reads use.
// It is a seam so the typed verdicts and the Unimplemented fallback are
// unit-tested without a live dial (#17095).
type haStateClient interface {
	GetClusterHAState(ctx context.Context, in *pb.GetClusterHAStateRequest, opts ...grpc.CallOption) (*pb.GetClusterHAStateResponse, error)
	ShowText(ctx context.Context, in *pb.ShowTextRequest, opts ...grpc.CallOption) (*pb.ShowTextResponse, error)
}

// clusterActionClient extends haStateClient with SystemAction so reset /
// kernel-rejoin flows can be unit-tested over an in-process client seam
// (#19519).
type clusterActionClient interface {
	haStateClient
	SystemAction(ctx context.Context, in *pb.SystemActionRequest, opts ...grpc.CallOption) (*pb.SystemActionResponse, error)
}

// haState fetches the typed HA state. Only codes.Unimplemented (a
// pre-#17095 daemon) falls back to the text parsers; every other error
// is returned so an unreadable instrument refuses rather than being
// re-judged through a second, text-shaped opinion.
func (g *grpcCluster) haState() (*pb.GetClusterHAStateResponse, error) {
	cli, closeFn, err := g.client()
	if err != nil {
		return nil, err
	}
	defer closeFn()
	return haStateFromClient(cli, g.ctx)
}

// haStateWithHold fetches the typed HA state and ensures the node-global
// kernel-upgrade hold fields are populated even during a rolling skew window
// against an older daemon that implements GetClusterHAState (#17095) without
// the #19519 kernel_upgrade_held field.
func (g *grpcCluster) haStateWithHold() (*pb.GetClusterHAStateResponse, error) {
	cli, closeFn, err := g.client()
	if err != nil {
		return nil, err
	}
	defer closeFn()
	return haStateWithHoldFromClient(cli, g.ctx)
}

func haStateWithHoldFromClient(cli haStateClient, ctxFn func() (context.Context, context.CancelFunc)) (*pb.GetClusterHAStateResponse, error) {
	st, err := haStateFromClient(cli, ctxFn)
	if err != nil {
		return nil, err
	}
	if st.KernelUpgradeHeld != nil {
		return st, nil
	}
	// Skew window (#19519): a daemon that implements GetClusterHAState
	// (#17095) but predates #19519 leaves kernel_upgrade_held unset (nil).
	// Read `show chassis cluster status`, which has rendered the node-global
	// "Held secondary: <reason>" line since #6495, so a new CLI still sees
	// an active kernel-upgrade hold on an older running daemon before cutover.
	ctx, cancel := ctxFn()
	resp, serr := cli.ShowText(ctx, &pb.ShowTextRequest{Topic: "chassis-cluster-status"})
	cancel()
	if serr != nil {
		return nil, fmt.Errorf("read chassis-cluster-status for kernel-upgrade hold: %w", serr)
	}
	held, reason := parseKernelUpgradeHold(resp.GetOutput())
	st.KernelUpgradeHeld = &held
	st.KernelUpgradeHoldReason = reason
	return st, nil
}

func haStateFromClient(cli haStateClient, ctxFn func() (context.Context, context.CancelFunc)) (*pb.GetClusterHAStateResponse, error) {
	ctx, cancel := ctxFn()
	resp, err := cli.GetClusterHAState(ctx, &pb.GetClusterHAStateRequest{})
	cancel()
	if err == nil {
		return resp, nil
	}
	if status.Code(err) != codes.Unimplemented {
		return nil, fmt.Errorf("get cluster HA state: %w", err)
	}
	// Pre-#17095 daemon: one-release text fallback (#17095). Deleted
	// with the parsers in cluster_cli_text_fallback.go after the window.
	return haStateFromTextFallback(cli, ctxFn)
}

func (g *grpcCluster) PeerAlive() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return st.GetPeerAlive(), nil
}

func (g *grpcCluster) SyncEstablished() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return st.GetSyncEstablished(), nil
}

func (g *grpcCluster) SessionSyncBulkPrimed() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return st.GetBulkPrimed(), nil
}

func (g *grpcCluster) DrainComplete() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return drainCompleteFromState(st), nil
}

// drainCompleteFromState is the typed STRONG drain predicate (#17095, #19396):
// peer alive + sync established, at least one enabled redundancy group, and
// for EVERY enabled redundancy group the local row is secondary, the peer row
// is primary, and the peer is NOT a #9452 fail-open DEGRADED promotion
// (peer_takeover_ready is not false, peer_weight is above the arm-debt floor,
// and peer_monitor_failures is empty). An RG with no peer row (UNKNOWN) or an
// empty/all-disabled RG set fails closed — the same per-RG pairing the text
// parser enforced (Codex r3 High). When talking to a pre-#19396 daemon
// (optional peer_takeover_ready / peer_weight absent), falls back to the
// local-secondary + peer-primary check for rolling-skew compatibility.
func drainCompleteFromState(st *pb.GetClusterHAStateResponse) bool {
	if st == nil || !st.GetPeerAlive() || !st.GetSyncEstablished() {
		return false
	}
	groups := st.GetRedundancyGroups()
	if len(groups) == 0 {
		return false
	}
	enabled := 0
	for _, rg := range groups {
		if rg.GetLocalState() == pb.RGNodeState_RG_NODE_STATE_DISABLED {
			continue
		}
		enabled++
		if rg.GetLocalState() != pb.RGNodeState_RG_NODE_STATE_SECONDARY ||
			rg.GetPeerState() != pb.RGNodeState_RG_NODE_STATE_PRIMARY {
			return false
		}
		if rg.PeerTakeoverReady != nil && !*rg.PeerTakeoverReady {
			return false
		}
		if rg.PeerWeight != nil && *rg.PeerWeight <= int32(cluster.ArmFloorWeight) {
			return false
		}
		if len(rg.GetPeerMonitorFailures()) > 0 {
			return false
		}
	}
	return enabled > 0
}

func (g *grpcCluster) HAProtocolCompatible() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	compat, _, _ := haProtocolVerdictFromState(st)
	return compat, nil
}

// haProtocolVerdictFromState is the typed decision half of
// HAProtocolCompatible: compatible iff both HA versions are PRESENT
// and equal. Absent (peer not alive / field not carried) fails closed
// with zero values for logging, mirroring the text verdict.
func haProtocolVerdictFromState(st *pb.GetClusterHAStateResponse) (bool, uint16, uint16) {
	if st == nil || st.LocalHaProtocol == nil || st.PeerHaProtocol == nil {
		return false, 0, 0
	}
	local, peer := uint16(*st.LocalHaProtocol), uint16(*st.PeerHaProtocol)
	return local == peer, local, peer
}

// PeerProtocolVersions returns the local/peer HA versions and the peer
// session-sync wire version from ONE typed fetch (#17095, ex-#14991).
// Absent peer values are reported via peerPresent=false (the caller
// decides — the rolling target gate refuses); malformed is
// unrepresentable in the typed channel, so there is no error case
// beyond transport.
func (g *grpcCluster) PeerProtocolVersions() (uint16, uint16, uint16, bool, error) {
	st, err := g.haState()
	if err != nil {
		return 0, 0, 0, false, err
	}
	return peerProtocolVersionsFromState(st)
}

func peerProtocolVersionsFromState(st *pb.GetClusterHAStateResponse) (uint16, uint16, uint16, bool, error) {
	if st != nil && st.LocalHaProtocol == nil && st.PeerHaProtocol != nil {
		// Absent local with a present peer is a garbled instrument, not
		// a zero local version: the typed server always carries the
		// local value (HAStateToProto), so this shape can only come
		// from the text fallback failing to parse the local HA line
		// while the peer line parsed. Refuse as an error — never
		// dereference the absent local, and never report peerPresent
		// for a check that cannot run (#18118 F1).
		return 0, 0, 0, false, fmt.Errorf("local HA protocol version not present in " +
			"cluster HA state while peer HA protocol is present — the compatibility " +
			"check cannot run, and an unreadable instrument is not evidence of compatibility")
	}
	if st == nil || st.PeerHaProtocol == nil || !st.GetSessionSyncWirePresent() {
		var local uint16
		if st != nil && st.LocalHaProtocol != nil {
			local = uint16(*st.LocalHaProtocol)
		}
		return local, 0, 0, false, nil
	}
	var wire uint16
	if st.PeerSessionSyncWire != nil {
		wire = uint16(*st.PeerSessionSyncWire)
	}
	return uint16(*st.LocalHaProtocol), uint16(*st.PeerHaProtocol), wire, true, nil
}

// SessionSyncWireCompatible reads the peer's advertised session-sync
// wire version from the typed state and asks pkg/cluster for the
// verdict (#7990). The verdict lives in pkg/cluster so there is ONE
// definition of "compatible" shared with the runtime side.
func (g *grpcCluster) SessionSyncWireCompatible() (bool, string, error) {
	st, err := g.haState()
	if err != nil {
		return false, "", err
	}
	return sessionSyncWireVerdictFromState(st)
}

// sessionSyncWireVerdictFromState is the typed decision half of
// SessionSyncWireCompatible (#17095). The absent-field case refuses as
// an ERROR (the instrument could not be read), exactly like the text
// verdict: the server renders the peer wire field whenever the peer is
// alive and PeerAlive gates first, so absence means the state could
// not be carried — never evidence of compatibility. A present field
func sessionSyncWireVerdictFromState(st *pb.GetClusterHAStateResponse) (bool, string, error) {
	if st == nil || !st.GetSessionSyncWirePresent() {
		return false, "", fmt.Errorf("peer session-sync wire version not present in " +
			"cluster HA state — the check cannot run, and an unreadable " +
			"instrument is not evidence of compatibility")
	}
	var peer uint16
	if st.PeerSessionSyncWire != nil {
		peer = uint16(*st.PeerSessionSyncWire)
	}
	okv, reason := cluster.SessionSyncWireCompatible(peer)
	return okv, reason, nil
}

func (g *grpcCluster) PeerTakeoverReady() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return peerTakeoverReadyFromState(st), nil
}

// peerTakeoverReadyFromState is the typed pre-demotion gate (#17095, #19396):
// peer alive, at least one enabled RG, and for every enabled RG:
//   - no LOCAL transfer/takeover/monitor blocker (so session transfer can run);
//   - the PEER is takeover-ready for that RG: no peer monitor failures,
//     peer_weight above cluster.ArmFloorWeight (rejecting weight 0 and the
//     DataplaneArmMonitorCost floor of 1), and peer_takeover_ready == true
//     (rejecting closed peer readiness gates, takeover holds, #16016 election
//     holds, stale heartbeats/expired echo leases, unadvertised RGs, and
//     non-eligible wire states).
//
// Rolling skew compatibility: against a pre-#19396 daemon or pre-#17095 text
// fallback where optional peer_takeover_ready is absent (nil), peer_state must
// still be PRIMARY or SECONDARY (failing closed on UNKNOWN/DISABLED/LOST/
// SECONDARY_HOLD). ForceSecondary enforces peer readiness server-side under
// m.mu before and after its pre-hook barrier, and DrainComplete /
// WaitForUpgradeHandoff reject #9452 DEGRADED peer promotions after demotion.
func peerTakeoverReadyFromState(st *pb.GetClusterHAStateResponse) bool {
	if st == nil || !st.GetPeerAlive() {
		return false
	}
	groups := st.GetRedundancyGroups()
	if len(groups) == 0 {
		return false
	}
	enabled := 0
	for _, rg := range groups {
		if rg.GetLocalState() == pb.RGNodeState_RG_NODE_STATE_DISABLED {
			continue
		}
		enabled++
		if !rg.GetTakeoverReady() || !rg.GetTransferReady() || len(rg.GetMonitorFailures()) > 0 {
			return false
		}
		if len(rg.GetPeerMonitorFailures()) > 0 {
			return false
		}
		if rg.PeerWeight != nil && *rg.PeerWeight <= int32(cluster.ArmFloorWeight) {
			return false
		}
		if rg.PeerTakeoverReady != nil {
			if !*rg.PeerTakeoverReady {
				return false
			}
		} else {
			switch rg.GetPeerState() {
			case pb.RGNodeState_RG_NODE_STATE_PRIMARY, pb.RGNodeState_RG_NODE_STATE_SECONDARY:
			default:
				return false
			}
		}
	}
	return enabled > 0
}

func (g *grpcCluster) KernelUpgradeHeld() (bool, string, error) {
	st, err := g.haStateWithHold()
	if err != nil {
		return false, "", err
	}
	return st.GetKernelUpgradeHeld(), st.GetKernelUpgradeHoldReason(), nil
}

func (g *grpcCluster) ForceSecondary() error {
	// Non-interactive demote via the documented automation path. Pass the
	// driver's drain deadline as an optional Target so the server's
	// WaitForUpgradeHandoff does not prematurely roll back at 10s when the
	// operator configured a longer --drain-deadline (pre-#19451 daemons
	// ignore Target cleanly) (#19451).
	target := ""
	if g.drainDeadline > 0 {
		d := g.drainDeadline
		if d > maxRollingUpgradeHandoffTimeout {
			d = maxRollingUpgradeHandoffTimeout
		}
		target = "handoff-timeout=" + d.String()
	}
	return g.systemActionWithTarget("in-service-upgrade", target)
}

func (g *grpcCluster) ResetFailover() error {
	// #19519 (residual of #15239): binary rolling failbacks and post-cut
	// rejoin must ONLY clear manual failover on each configured RG — they
	// must NEVER send `cluster-rejoin` (`Manager.ResetAllFailover`), which
	// unconditionally clears the node-global kernel-upgrade election hold.
	// Enumerate configured RGs from HA state in deterministic ascending order
	// (RG0 before data RGs) and issue per-RG `cluster-failover-reset:<rg>`,
	// which preserves `kernelUpgradeHold` on both current and pre-#19519
	// daemons (#15239).
	cli, closeFn, err := g.client()
	if err != nil {
		return err
	}
	defer closeFn()
	return resetManualFailoverWithClient(cli, g.ctx, g.actionCtx)
}

func resetManualFailoverWithClient(
	cli clusterActionClient,
	ctxFn func() (context.Context, context.CancelFunc),
	actionCtxFn func(action string, activeRGCount int) (context.Context, context.CancelFunc),
) error {
	st, err := haStateFromClient(cli, ctxFn)
	if err != nil {
		return fmt.Errorf("reset failover: %w", err)
	}
	groups := st.GetRedundancyGroups()
	if len(groups) == 0 {
		return fmt.Errorf("reset failover: no redundancy groups in cluster HA state")
	}
	rgIDs := make([]int, 0, len(groups))
	seen := make(map[int]struct{}, len(groups))
	for _, rg := range groups {
		id := int(rg.GetId())
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		rgIDs = append(rgIDs, id)
	}
	sort.Ints(rgIDs)
	for _, id := range rgIDs {
		action := fmt.Sprintf("cluster-failover-reset:%d", id)
		ctx, cancel := actionCtxFn(action, len(rgIDs))
		_, err := cli.SystemAction(ctx, &pb.SystemActionRequest{Action: action})
		cancel()
		if err != nil {
			return fmt.Errorf("reset failover for redundancy group %d: %w", id, err)
		}
	}
	return nil
}

func (g *grpcCluster) KernelRejoin() error {
	// The kernel-channel orchestrator rejoin (`xpfd upgrade kernel rejoin` /
	// RejoinAndConfirm) is a verified NODE rejoin: it clears every configured
	// RG's manual failover AND the node-global kernel-upgrade election hold,
	// synchronously (#15239, A56-01; separated from binary rolling in #19519).
	// Fail closed on the action error: RejoinAndConfirm's per-RG readback
	// (LocalRejoinComplete, #5044/#5138) then refuses to confirm, so the roll
	// stops instead of advancing to drain the peer.
	return g.systemAction("cluster-rejoin")
}

// LocalRejoinComplete reports whether the local node has left the
// ForceSecondary drain AND is actually takeover-ready for EVERY enabled
// redundancy group (#5138, #19396) AND is not held secondary by a node-global
// kernel-upgrade election hold (#19519): every enabled RG in the typed state
// is in PRIMARY or SECONDARY local state (rejecting SECONDARY_HOLD, LOST,
// UNKNOWN, and unknown future enum values), has weight above
// cluster.ArmFloorWeight (rejecting both weight-0 drain and the weight-1
// DataplaneArmMonitorCost arm-debt floor), TakeoverReady == true (requiring
// rg.Ready == true and elapsed takeover-hold window), no local monitor
// failures, and kernel_upgrade_held is false.
func (g *grpcCluster) LocalRejoinComplete() (bool, error) {
	st, err := g.haStateWithHold()
	return localRejoinCompleteFromState(st, err)
}

func localRejoinCompleteFromState(st *pb.GetClusterHAStateResponse, stateErr error) (bool, error) {
	if stateErr != nil {
		return false, fmt.Errorf("read cluster HA state for per-RG rejoin: %w", stateErr)
	}
	if st.GetKernelUpgradeHeld() {
		return false, nil
	}
	groups := st.GetRedundancyGroups()
	if len(groups) == 0 {
		return false, nil
	}
	enabled := 0
	for _, rg := range groups {
		switch rg.GetLocalState() {
		case pb.RGNodeState_RG_NODE_STATE_DISABLED:
			continue
		case pb.RGNodeState_RG_NODE_STATE_PRIMARY, pb.RGNodeState_RG_NODE_STATE_SECONDARY:
		default:
			return false, nil
		}
		enabled++
		if rg.GetWeight() <= int32(cluster.ArmFloorWeight) || !rg.GetTakeoverReady() || len(rg.GetMonitorFailures()) > 0 {
			return false, nil
		}
	}
	return enabled > 0, nil
}

func (g *grpcCluster) LocalPrimary() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	for _, rg := range st.GetRedundancyGroups() {
		if rg.GetLocalState() == pb.RGNodeState_RG_NODE_STATE_PRIMARY {
			return true, nil
		}
	}
	return false, nil
}

func (g *grpcCluster) LocalAllSecondary() (bool, error) {
	st, err := g.haState()
	if err != nil {
		return false, err
	}
	return localAllSecondaryFromState(st), nil
}

// localAllSecondaryFromState reports whether the peer is alive, at least one
// redundancy group is configured, and every redundancy group is explicitly in
// a non-forwarding passive state: DISABLED, or local SECONDARY/SECONDARY_HOLD
// with peer PRIMARY (#19289). Unlike drainCompleteFromState it does not
// require SyncEstablished, so a parked unhealthy target or resumed rollback
// whose helper failed to establish session sync can still be rolled back once
// confirmed non-primary while the peer owns every RG. Fails closed on nil
// state, dead peer, empty RG list, or any RG with local state PRIMARY,
// UNKNOWN, or LOST.
func localAllSecondaryFromState(st *pb.GetClusterHAStateResponse) bool {
	if st == nil || !st.GetPeerAlive() {
		return false
	}
	groups := st.GetRedundancyGroups()
	if len(groups) == 0 {
		return false
	}
	for _, rg := range groups {
		switch rg.GetLocalState() {
		case pb.RGNodeState_RG_NODE_STATE_DISABLED:
			continue
		case pb.RGNodeState_RG_NODE_STATE_SECONDARY, pb.RGNodeState_RG_NODE_STATE_SECONDARY_HOLD:
			if rg.GetPeerState() != pb.RGNodeState_RG_NODE_STATE_PRIMARY {
				return false
			}
		default:
			return false
		}
	}
	return true
}
