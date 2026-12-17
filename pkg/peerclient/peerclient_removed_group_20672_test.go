package peerclient_test

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/peerclient"
)

// TestReconcileRemovedLocalGroupReturnsUnknown20672 pins #20672:
// when a local redundancy group is removed during configuration turnover while
// the peer still advertises it as primary, a timed-out targeted failover proxy
// leg must reconcile to OutcomeUnknown (not OutcomeCommitted). Stable local
// secondary + peer primary still reconciles to OutcomeCommitted, and stable
// local primary + peer primary still reconciles to OutcomeUnknown.
func TestReconcileRemovedLocalGroupReturnsUnknown20672(t *testing.T) {
	op := clusterfailover.Op{
		Kind: clusterfailover.KindRGFailoverNode,
		RG:   1,
		Node: 1,
	}

	t.Run("removed local group with live peer-primary row reconciles Unknown", func(t *testing.T) {
		mgr := cluster.NewManager(0, 1)
		t.Cleanup(mgr.Stop)
		mgr.UpdateConfig(&config.ClusterConfig{
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
				{ID: 2, NodePriorities: map[int]int{0: 100, 1: 90}},
			},
		})
		mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
		mgr.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

		// Sanity: while RG 1 is still locally configured as secondary,
		// timed-out proxy leg reconciles to OutcomeCommitted.
		if _, outcome := peerclient.Reconcile(mgr, op, context.DeadlineExceeded); outcome != peerclient.OutcomeCommitted {
			t.Fatalf("before removal: outcome = %v, want OutcomeCommitted", outcome)
		}

		// Local configuration turnover removes RG 1 while the peer's live
		// heartbeat row still reports RG 1 as primary.
		mgr.UpdateConfig(&config.ClusterConfig{
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 2, NodePriorities: map[int]int{0: 100, 1: 90}},
			},
		})
		mgr.SetPeerGroupStateForTesting(1, cluster.StatePrimary)

		msg, outcome := peerclient.Reconcile(mgr, op, context.DeadlineExceeded)
		if outcome != peerclient.OutcomeUnknown {
			t.Fatalf("after local RG removal: outcome = %v (msg=%q), want OutcomeUnknown", outcome, msg)
		}
		if !strings.Contains(msg, "no longer locally configured") || !strings.Contains(msg, "verify ownership before retrying") {
			t.Fatalf("unexpected removed-group message: %q", msg)
		}
	})

	t.Run("stable local secondary still commits and dual-primary stays Unknown", func(t *testing.T) {
		mgr := goldenManager16154(1)
		t.Cleanup(mgr.Stop)
		if _, outcome := peerclient.Reconcile(mgr, op, context.DeadlineExceeded); outcome != peerclient.OutcomeCommitted {
			t.Fatalf("stable secondary: outcome = %v, want OutcomeCommitted", outcome)
		}
		mgr.SetGroupStateForTesting(1, cluster.StatePrimary)
		if _, outcome := peerclient.Reconcile(mgr, op, context.DeadlineExceeded); outcome != peerclient.OutcomeUnknown {
			t.Fatalf("dual-primary: outcome = %v, want OutcomeUnknown", outcome)
		}
	})
}
