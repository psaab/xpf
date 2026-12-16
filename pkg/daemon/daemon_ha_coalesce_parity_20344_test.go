package daemon

import (
	"context"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
)

// TestClusterPromotionBatchMatchesSingleEventImmediateRethNeighborSync20344
// verifies single-vs-batch actuator parity: a multi-RG promotion burst routed
// through handleClusterPromotionBatch enqueues the same #18621 immediate
// RETH-neighbor sync nudge as a single-RG promotion on ownership edges, while
// a non-edge re-emission (Primary -> Primary) does not trigger a spurious push.
func TestClusterPromotionBatchMatchesSingleEventImmediateRethNeighborSync20344(t *testing.T) {
	t.Run("single-RG promotion enqueues immediate push", func(t *testing.T) {
		d, _, _ := newCoalesceDaemon18641(t)
		d.rethNeighSync.immediateCh = make(chan struct{}, 2)
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		if got := len(d.rethNeighSync.immediateCh); got != 1 {
			t.Fatalf("single-RG promotion immediateCh len = %d, want 1", got)
		}
	})

	t.Run("multi-RG promotion batch enqueues immediate push once", func(t *testing.T) {
		d, rec, _ := newCoalesceDaemon18641(t)
		d.rethNeighSync.immediateCh = make(chan struct{}, 2)
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		d.cluster.SetGroupStateForTesting(2, cluster.StatePrimary)

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary},
		}, nil)

		calls := rec.snapshotHACalls()
		if len(calls) != 1 || calls[0].kind != "batch" {
			t.Fatalf("expected batched promotion path, got HA calls %+v", calls)
		}
		if got := len(d.rethNeighSync.immediateCh); got != 1 {
			t.Fatalf("multi-RG promotion batch immediateCh len = %d, want 1", got)
		}
	})

	t.Run("multi-RG primary-to-primary re-emission does not enqueue immediate push", func(t *testing.T) {
		d, _, _ := newCoalesceDaemon18641(t)
		d.rethNeighSync.immediateCh = make(chan struct{}, 2)
		d.cluster.SetGroupStateForTesting(1, cluster.StatePrimary)
		d.cluster.SetGroupStateForTesting(2, cluster.StatePrimary)

		d.dispatchClusterEvents(context.Background(), []cluster.ClusterEvent{
			{GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StatePrimary},
			{GroupID: 2, OldState: cluster.StatePrimary, NewState: cluster.StatePrimary},
		}, nil)

		if got := len(d.rethNeighSync.immediateCh); got != 0 {
			t.Fatalf("non-edge primary-to-primary batch immediateCh len = %d, want 0", got)
		}
	})
}
