package grpcapi

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var pairOctet19396 atomic.Int32

// startTwoManagerLoopbackPair19396 starts nodeB (node 0, primary/ready) and
// nodeA (node 1, secondary) exchanging real UDP heartbeats on loopback with
// ControlInterface set so the cluster readiness gate and #18731 XPFR wire
// section are active.
func startTwoManagerLoopbackPair19396(t *testing.T) (nodeB, nodeA *cluster.Manager) {
	t.Helper()
	cfg := func(node int) *config.ClusterConfig {
		return &config.ClusterConfig{
			ClusterID:          1,
			NodeID:             node,
			ControlInterface:   "lo",
			HeartbeatInterval:  50,
			HeartbeatThreshold: 20,
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 0, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
				{ID: 1, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
			},
		}
	}
	nodeB = cluster.NewManager(0, 1)
	nodeA = cluster.NewManager(1, 1)
	nodeB.UpdateConfig(cfg(0))
	nodeA.UpdateConfig(cfg(1))
	for _, id := range []int{0, 1} {
		nodeB.SetMonitorWeight(id, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
		nodeA.SetMonitorWeight(id, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
		nodeB.SetRGReady(id, true, nil)
		nodeA.SetRGReady(id, true, nil)
	}
	seq := int(pairOctet19396.Add(1))
	pid := os.Getpid()
	bAddr := fmt.Sprintf("127.%d.%d.1", 10+((pid+seq*7)>>8)%200, (pid+seq*13)%250+1)
	aAddr := fmt.Sprintf("127.%d.%d.2", 10+((pid+seq*7)>>8)%200, (pid+seq*13)%250+1)
	if err := nodeB.StartHeartbeat(bAddr, aAddr, "", "lo"); err != nil {
		t.Fatalf("nodeB StartHeartbeat: %v", err)
	}
	t.Cleanup(nodeB.StopHeartbeat)
	if err := nodeA.StartHeartbeat(aAddr, bAddr, "", "lo"); err != nil {
		t.Fatalf("nodeA StartHeartbeat: %v", err)
	}
	t.Cleanup(nodeA.StopHeartbeat)

	waitCondition19396(t, 5*time.Second, "two-manager pair convergence", func() bool {
		stB := nodeB.HAState()
		if !stB.PeerAlive || len(stB.Groups) != 2 {
			return false
		}
		for _, g := range stB.Groups {
			if g.LocalState != cluster.StatePrimary || !g.TakeoverReady ||
				!g.PeerStateKnown || g.PeerState != cluster.StateSecondary ||
				!g.PeerTakeoverReadyKnown || !g.PeerTakeoverReady {
				return false
			}
		}
		return true
	})
	return nodeB, nodeA
}

func waitCondition19396(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// TestGetClusterHAStateAndSystemActionPeerTakeoverReady19396 verifies over real
// two-Manager UDP heartbeats that:
//  1. HAStateToProto / GetClusterHAState exports optional peer_takeover_ready
//     and peer_weight accurately when secondary A sets SetRGReady(1, false).
//  2. SystemAction("in-service-upgrade") on ready primary B refuses with
//     FailedPrecondition rather than demoting B and pushing A into #9452
//     DEGRADED promotion.
//  3. Once A becomes ready again, GetClusterHAState reports
//     peer_takeover_ready=true and SystemAction("in-service-upgrade") drains
//     and confirms handoff cleanly.
func TestGetClusterHAStateAndSystemActionPeerTakeoverReady19396(t *testing.T) {
	nodeB, nodeA := startTwoManagerLoopbackPair19396(t)
	srvB := &Server{cluster: nodeB}

	// Mark secondary node A unready on RG1 while keeping weight 255.
	nodeA.SetRGReady(1, false, []string{"helper restarting"})
	waitCondition19396(t, 5*time.Second, "nodeB observes peer A RG1 not takeover-ready", func() bool {
		resp := HAStateToProto(nodeB.HAState())
		if len(resp.GetRedundancyGroups()) != 2 {
			return false
		}
		rg1 := resp.GetRedundancyGroups()[1]
		return rg1.PeerTakeoverReady != nil && !*rg1.PeerTakeoverReady
	})

	resp, err := srvB.GetClusterHAState(context.Background(), &pb.GetClusterHAStateRequest{})
	if err != nil {
		t.Fatalf("GetClusterHAState: %v", err)
	}
	rg0 := resp.GetRedundancyGroups()[0]
	rg1 := resp.GetRedundancyGroups()[1]
	if rg0.PeerTakeoverReady == nil || !*rg0.PeerTakeoverReady {
		t.Fatalf("RG0 peer_takeover_ready = %v, want &true", rg0.PeerTakeoverReady)
	}
	if rg1.PeerTakeoverReady == nil || *rg1.PeerTakeoverReady {
		t.Fatalf("RG1 peer_takeover_ready = %v, want &false", rg1.PeerTakeoverReady)
	}
	if rg1.PeerWeight == nil || *rg1.PeerWeight != 255 {
		t.Fatalf("RG1 peer_weight = %v, want &255", rg1.PeerWeight)
	}

	// SystemAction("in-service-upgrade") must refuse before demoting nodeB.
	_, err = srvB.SystemAction(context.Background(), &pb.SystemActionRequest{
		Action: "in-service-upgrade",
		Target: "handoff-timeout=1s",
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SystemAction(in-service-upgrade) against unready peer: code=%v err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "not ready to take over") {
		t.Fatalf("error = %v, want peer takeover-ready refusal", err)
	}
	if !nodeB.IsLocalPrimary(0) || !nodeB.IsLocalPrimary(1) {
		t.Fatal("nodeB must remain primary after refused in-service-upgrade")
	}
	if nodeA.IsLocalPrimary(0) || nodeA.IsLocalPrimary(1) {
		t.Fatal("unready nodeA must not promote DEGRADED")
	}

	// Recover nodeA readiness -> GetClusterHAState flips peer_takeover_ready=true
	// and in-service-upgrade drains and confirms handoff cleanly.
	nodeA.SetRGReady(1, true, nil)
	waitCondition19396(t, 5*time.Second, "nodeB observes peer A RG1 takeover-ready", func() bool {
		r := HAStateToProto(nodeB.HAState())
		return len(r.GetRedundancyGroups()) == 2 &&
			r.GetRedundancyGroups()[1].PeerTakeoverReady != nil &&
			*r.GetRedundancyGroups()[1].PeerTakeoverReady
	})

	out, err := srvB.SystemAction(context.Background(), &pb.SystemActionRequest{
		Action: "in-service-upgrade",
		Target: "handoff-timeout=3s",
	})
	if err != nil {
		t.Fatalf("SystemAction(in-service-upgrade) against ready peer failed: %v", err)
	}
	if !strings.Contains(out.GetMessage(), "traffic drained to peer") {
		t.Fatalf("unexpected drain message: %q", out.GetMessage())
	}
	if !nodeA.IsLocalPrimary(0) || !nodeA.IsLocalPrimary(1) {
		t.Fatalf("nodeA must own RG0 and RG1 after confirmed drain: rg0=%v rg1=%v",
			nodeA.IsLocalPrimary(0), nodeA.IsLocalPrimary(1))
	}
}

// TestGetClusterHAStateExportsPeerMonitorFailures19396 verifies that
// HAStateToProto / GetClusterHAState carries non-empty PeerMonitorFailures on
// the wire and flips peer_takeover_ready to false when the peer advertises a
// failed monitor (RED if server_cluster_ha_state.go drops PeerMonitorFailures).
func TestGetClusterHAStateExportsPeerMonitorFailures19396(t *testing.T) {
	m := cluster.NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	m.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []cluster.HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 155, State: uint8(cluster.StateSecondary)},
		},
		Monitors: []cluster.HeartbeatMonitor{
			{RGID: 1, Weight: 100, Up: false, Interface: "ge-0/0/1"},
		},
	})
	s := &Server{cluster: m}
	resp, err := s.GetClusterHAState(context.Background(), &pb.GetClusterHAStateRequest{})
	if err != nil {
		t.Fatalf("GetClusterHAState: %v", err)
	}
	if len(resp.GetRedundancyGroups()) != 2 {
		t.Fatalf("groups = %d, want 2", len(resp.GetRedundancyGroups()))
	}
	rg1 := resp.GetRedundancyGroups()[1]
	if got := rg1.GetPeerMonitorFailures(); len(got) != 1 || got[0] != "ge-0/0/1" {
		t.Fatalf("RG1 PeerMonitorFailures = %v, want [ge-0/0/1]", got)
	}
	if rg1.PeerTakeoverReady == nil || *rg1.PeerTakeoverReady {
		t.Fatalf("RG1 PeerTakeoverReady = %v, want &false with failed peer monitor", rg1.PeerTakeoverReady)
	}
	if rg1.PeerWeight == nil || *rg1.PeerWeight != 155 {
		t.Fatalf("RG1 PeerWeight = %v, want &155", rg1.PeerWeight)
	}
}
