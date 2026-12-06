// Phase 11 of #1043: extract the chassis-forwarding and
// chassis-cluster-* ShowText case bodies into dedicated methods. Same
// methodology as Phases 1-10: semantic relocation, no behavior change.
// Each case body is moved verbatim apart from `&buf` references
// becoming `buf` (passed-in `*strings.Builder`) and `break`-on-guard
// patterns flattened into early-return form.
//
// `showChassisForwarding` takes `ctx` because the original case used
// `metadata.FromIncomingContext(ctx)` and called the peer-dial helper
// `s.dialAndShowForwarding(ctx)` for cluster mode. Error/output
// semantics are preserved.
//
// `chassis-hardware` is left in the dispatcher: it is a trivial
// `return s.ShowText(ctx, &pb.ShowTextRequest{Topic: "chassis"})`
// alias and extracting it would not improve readability.

package grpcapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	dpformat "github.com/psaab/xpf/pkg/dataplane/userspace/format"
)

// showChassisForwarding renders the Junos-style forwarding-daemon
// health view (#877). In cluster mode it composes node0:/node1:
// blocks; the `xpf-no-peer:1` gRPC metadata bypasses the peer dial
// to prevent infinite recursion (#879).
func (s *Server) showChassisForwarding(ctx context.Context, buf *strings.Builder) {
	// #5883 / #19491: the no-peer hop marker is read from the unforgeable
	// in-process capability, and any unary call admitted on the fabric listener
	// is structurally peer-originated so stripping xpf-no-peer can never cause
	// a fabric call to re-proxy back to the peer.
	isPeerCall := peerMarkersFromContext(ctx).noPeer || fabricAuthUnaryContext(ctx)

	localBuf := s.buildLocalForwarding()

	if s.cluster == nil || isPeerCall {
		buf.WriteString(localBuf)
		return
	}

	// Cluster mode, original (non-peer) call — compose two blocks.
	localNodeID := s.cluster.NodeID()
	fmt.Fprintf(buf, "node%d:\n%s\n%s",
		localNodeID, chassisForwardingSeparator, localBuf)

	peerResp, peerErr := s.dialAndShowForwarding(ctx)
	peerAlive := s.cluster.PeerAlive()
	expectedPeerNodeID := 0
	if peerAlive {
		expectedPeerNodeID = s.cluster.PeerNodeID()
	}
	var responderNodeID *int32
	if peerResp != nil {
		responderNodeID = peerResp.ResponderNodeId
	}
	peerLabel := chassisForwardingPeerLabel(responderNodeID, peerAlive, expectedPeerNodeID)
	fmt.Fprintf(buf, "\n%s:\n%s\n", peerLabel, chassisForwardingSeparator)
	if peerErr != nil {
		fmt.Fprintf(buf, "FWDD status:\n  (peer unreachable: %s)\n", peerErr)
	} else if peerResp != nil {
		buf.WriteString(peerResp.Output)
	}
}

func chassisForwardingPeerLabel(responderNodeID *int32, peerAlive bool, expectedPeerNodeID int) string {
	if responderNodeID == nil {
		return "node?"
	}
	label := fmt.Sprintf("node%d", *responderNodeID)
	if peerAlive && int(*responderNodeID) != expectedPeerNodeID {
		return fmt.Sprintf("%s (identity mismatch: expected node%d)", label, expectedPeerNodeID)
	}
	return label
}

// showChassisClusterStatus renders the cluster status (also serves the
// `chassis-cluster-status` alias).
func (s *Server) showChassisClusterStatus(buf *strings.Builder) {
	if s.cluster != nil {
		buf.WriteString(s.cluster.FormatStatus())
		s.appendFabricClockSkew(buf)
	} else {
		fmt.Fprintln(buf, "Cluster not configured")
	}
	s.appendClockSkewAlarm(buf)
	if s.store != nil {
		buf.WriteString(cluster.FormatVRRPConfigRows(s.store.ActiveConfig()))
	}
}

// appendFabricClockSkew surfaces the #6708 measured peer wall-clock skew.
//
// It is written HERE rather than inside cluster.FormatStatus because the
// measurement belongs to the fabric gRPC listener, which lives in this package;
// pushing it down into pkg/cluster would invert the dependency for one line of
// output. Nothing is printed when no skew has been measured, so a healthy
// cluster's status is byte-identical to before.
//
// Why it matters here specifically: a skew past the fabric auth window kills
// every cross-node RPC while VRRP and failover keep working, so `show chassis
// cluster status` reports a perfectly healthy cluster while every cross-node
// query returns LOCAL-ONLY. This is the line that connects the two.
func (s *Server) appendFabricClockSkew(buf *strings.Builder) {
	skew, ok := s.FabricPeerClockSkew()
	if !ok {
		return
	}
	dir := "ahead of"
	if skew < 0 {
		dir = "behind"
		skew = -skew
	}
	fmt.Fprintf(buf, "\nWarning: peer wall clock is %ds %s this node (fabric auth window %ds).\n"+
		"  Cross-node fabric RPCs (session queries, aggregation, clear propagation,\n"+
		"  cross-node failover) are failing authentication. Forwarding, VRRP and\n"+
		"  failover are unaffected. Synchronise NTP on both nodes.\n",
		skew, dir, fabricAuthWindowSeconds)
}

// appendClockSkewAlarm surfaces the daemon-resident pre-break clock alarm
// beside the post-break measured-skew diagnosis above (#10025). The callback
// is nil in standalone/unit-test servers, and an empty snapshot is silent.
func (s *Server) appendClockSkewAlarm(buf *strings.Builder) {
	if s.clockSkewAlarmsFn == nil {
		return
	}
	for _, alarm := range s.clockSkewAlarmsFn() {
		fmt.Fprintf(buf, "\nWarning: %s\n", alarm.Summary())
	}
}

// showChassisClusterInterfaces renders cluster RETH interfaces.
func (s *Server) showChassisClusterInterfaces(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	input := s.buildInterfacesInput()
	buf.WriteString(s.cluster.FormatInterfaces(input))
}

// showChassisClusterInformation renders cluster identity (cluster-id,
// node-id, RETH count, heartbeat tunables, redundancy-group count).
// Falls back to config-derived values when no live cluster manager.
func (s *Server) showChassisClusterInformation(buf *strings.Builder) {
	if s.cluster != nil {
		buf.WriteString(s.cluster.FormatInformation())
		return
	}
	cfg := s.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	cc := cfg.Chassis.Cluster
	hbInterval := cc.HeartbeatInterval
	if hbInterval == 0 {
		hbInterval = int(cluster.DefaultHeartbeatInterval.Milliseconds())
	}
	hbThreshold := cc.HeartbeatThreshold
	if hbThreshold == 0 {
		hbThreshold = cluster.DefaultHeartbeatThreshold
	}
	fmt.Fprintf(buf, "Cluster ID: %d\n", cc.ClusterID)
	fmt.Fprintf(buf, "Node ID: %d\n", cc.NodeID)
	fmt.Fprintf(buf, "RETH count: %d\n", cc.RethCount)
	fmt.Fprintf(buf, "Heartbeat interval: %d ms\n", hbInterval)
	fmt.Fprintf(buf, "Heartbeat threshold: %d\n", hbThreshold)
	fmt.Fprintf(buf, "Redundancy groups: %d\n", len(cc.RedundancyGroups))
}

// showChassisClusterStatistics renders aggregate cluster statistics.
func (s *Server) showChassisClusterStatistics(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	buf.WriteString(s.cluster.FormatStatistics())
	if s.deltaSchemaWithheldFn != nil {
		if n := s.deltaSchemaWithheldFn(); n > 0 {
			fmt.Fprintf(buf, "    Session-delta schema batches withheld: %d\n", n)
		}
	}
}

// showChassisClusterControlPlaneStatistics renders control-plane
// (heartbeat / sync) cluster statistics.
func (s *Server) showChassisClusterControlPlaneStatistics(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	buf.WriteString(s.cluster.FormatControlPlaneStatistics())
}

// showChassisClusterDataPlaneStatistics renders data-plane cluster
// statistics, plus the userspace data-plane status summary if
// available.
func (s *Server) showChassisClusterDataPlaneStatistics(filter string, buf *strings.Builder) {
	if filter != "" {
		baseline, isBaseline, err := dpuserspace.ParseSessionDeltaLossProbeFilter(filter)
		if err != nil {
			fmt.Fprintf(buf, "Session-delta loss probe invalid: %v\n", err)
			return
		}
		provider, ok := s.dpProbe().(interface {
			SessionDeltaLossProbe(*dpuserspace.SessionDeltaLossBaseline) (*dpuserspace.SessionDeltaLossProbeResponse, error)
		})
		if !ok {
			fmt.Fprintln(buf, "Session-delta loss probe unavailable")
			return
		}
		response, err := provider.SessionDeltaLossProbe(baseline)
		if err != nil {
			fmt.Fprintf(buf, "Session-delta loss probe failed: %v\n", err)
			return
		}
		output, err := dpuserspace.FormatSessionDeltaLossProbe(response, isBaseline)
		if err != nil {
			fmt.Fprintf(buf, "Session-delta loss probe invalid: %v\n", err)
			return
		}
		buf.WriteString(output)
		return
	}
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	buf.WriteString(s.cluster.FormatDataPlaneStatistics())
	if status, err := s.userspaceDataplaneStatus(); err == nil {
		buf.WriteString("\n")
		buf.WriteString(dpformat.FormatStatusSummary(status))
	}
}

// showChassisClusterDataPlaneInterfaces renders cluster data-plane
// interface bindings, plus the userspace data-plane bindings list if
// available.
func (s *Server) showChassisClusterDataPlaneInterfaces(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	buf.WriteString(s.cluster.FormatDataPlaneInterfaces())
	if status, err := s.userspaceDataplaneStatus(); err == nil {
		buf.WriteString("\n")
		buf.WriteString(dpformat.FormatBindings(status))
	}
}

// showChassisClusterDataPlaneFairness renders the userspace per-CoS
// fairness RSS structure snapshot.
func (s *Server) showChassisClusterDataPlaneFairness(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	status, err := s.userspaceDataplaneStatus()
	if err != nil {
		fmt.Fprintf(buf, "Userspace status unavailable: %v\n", err)
		return
	}
	buf.WriteString(dpformat.FormatFairnessRSS(status, dpuserspace.FairnessRSSExpectationsFromConfig(s.store.ActiveConfig())))
}

// showChassisClusterDataPlaneFlows renders the bounded active
// flow-to-worker diagnostic map.
func (s *Server) showChassisClusterDataPlaneFlows(filter string, buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	limit, err := dpformat.ParseFlowWorkerMapLimitSpec(filter)
	if err != nil {
		fmt.Fprintf(buf, "syntax error: %v\n", err)
		return
	}
	status, err := s.userspaceDataplaneStatus()
	if err != nil {
		fmt.Fprintf(buf, "Userspace status unavailable: %v\n", err)
		return
	}
	buf.WriteString(dpformat.FormatFlowWorkerMap(status, limit))
}

// showChassisClusterIPMonitoringStatus renders the IP-monitoring
// (RPM-driven RG transition) status table.
func (s *Server) showChassisClusterIPMonitoringStatus(buf *strings.Builder) {
	if s.cluster == nil {
		fmt.Fprintln(buf, "Cluster not configured")
		return
	}
	buf.WriteString(s.cluster.FormatIPMonitoringStatus())
}

// showChassisClusterFabricStatistics renders BPF-level fabric redirect
// counters (cross-chassis forwarding telemetry).
func (s *Server) showChassisClusterFabricStatistics(buf *strings.Builder) {
	if s.dp == nil || !s.dp.IsLoaded() {
		fmt.Fprintln(buf, "Dataplane not loaded")
		return
	}
	// #17193: shared snapshot classification. #3345: a genuine failure
	// still warns; #13274: GlobalCtrFabricRedirect is known-unsourced on
	// userspace, so it renders "unavailable" with no warning and no
	// fabricated 0.
	snap := dataplane.ReadGlobalCounters(s.dp,
		dataplane.GlobalCtrFabricRedirect, dataplane.GlobalCtrFabricRedirectFab0,
		dataplane.GlobalCtrFabricRedirectFab1, dataplane.GlobalCtrFabricRedirectZone,
		dataplane.GlobalCtrFabricFwdDrop)
	line := func(label string, idx uint32) {
		if snap.IsUnavailable(idx) {
			fmt.Fprintf(buf, "    %-26s %s\n", label, "unavailable")
			return
		}
		v, _ := snap.Value(idx)
		fmt.Fprintf(buf, "    %-26s %d\n", label, v)
	}
	fmt.Fprintln(buf, "Fabric redirect statistics:")
	if snap.Err != nil {
		fmt.Fprintf(buf, "warning: fabric counter read failed (statistics may be incomplete): %v\n", snap.Err)
	}
	line("Total redirects:", dataplane.GlobalCtrFabricRedirect)
	line("fab0 redirects:", dataplane.GlobalCtrFabricRedirectFab0)
	line("fab1 redirects:", dataplane.GlobalCtrFabricRedirectFab1)
	line("Zone-encoded redirects:", dataplane.GlobalCtrFabricRedirectZone)
	line("Redirect drops:", dataplane.GlobalCtrFabricFwdDrop)
	fmt.Fprintln(buf)
	fmt.Fprintln(buf, "Note: XDP-redirected packets bypass AF_PACKET (tcpdump).")
	fmt.Fprintln(buf, "Use these counters or 'monitor interface <fab>' for fabric telemetry.")
}

// showChassisClusterFenceStatus renders peer fencing config and history
// (#15775). With no live manager it falls back to the configured action.
func (s *Server) showChassisClusterFenceStatus(buf *strings.Builder) {
	if s.cluster != nil {
		buf.WriteString(s.cluster.FormatFenceStatus())
		return
	}
	action := "disabled"
	if s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil && cfg.Chassis.Cluster != nil && cfg.Chassis.Cluster.PeerFencing != "" {
			action = cfg.Chassis.Cluster.PeerFencing
		}
	}
	fmt.Fprintln(buf, "Peer fencing:")
	fmt.Fprintf(buf, "  Action: %s\n", action)
	fmt.Fprintln(buf, "  Attempts: none")
	fmt.Fprintln(buf)
}
