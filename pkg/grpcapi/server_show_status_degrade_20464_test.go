package grpcapi

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type slowCountDP20464 struct {
	grpcRuntime
	err error
}

func (*slowCountDP20464) IsLoaded() bool { return true }

func (d *slowCountDP20464) SessionCountContext(ctx context.Context) (int, int, error) {
	if d.err != nil {
		return 0, 0, d.err
	}
	<-ctx.Done()
	return 0, 0, ctx.Err()
}

// TestGetStatusDegradesOnWalkErrorAndSlowWalk20464 verifies that loopback
// GetStatus degrades SessionCount to 0 and returns liveness/cluster facts on
// walk errors and sub-budget timeouts without failing CLI login probes, while
// still failing closed on explicit caller cancellation (#20464).
func TestGetStatusDegradesOnWalkErrorAndSlowWalk20464(t *testing.T) {
	origBudget := statusSessionCountBudget
	statusSessionCountBudget = 40 * time.Millisecond
	t.Cleanup(func() { statusSessionCountBudget = origBudget })

	mgr := cluster.NewManager(0, 10)
	mgr.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100}},
		},
	})
	mgr.SetGroupStateForTesting(0, cluster.StatePrimary)

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))

	t.Run("walk_error_degrades", func(t *testing.T) {
		s := &Server{
			startTime: time.Now().Add(-time.Minute),
			store:     store,
			dp:        &slowCountDP20464{err: errors.New("iteration aborted under churn")},
			cluster:   mgr,
		}
		resp, err := s.GetStatus(context.Background(), &pb.GetStatusRequest{})
		if err != nil {
			t.Fatalf("GetStatus(walk error) err = %v, want nil", err)
		}
		if !resp.DataplaneLoaded || resp.ClusterRole != "primary" || resp.SessionCount != 0 {
			t.Fatalf("GetStatus(walk error) = %+v, want DataplaneLoaded=true, ClusterRole=primary, SessionCount=0", resp)
		}
		if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("SessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("slow_walk_beats_caller_deadline", func(t *testing.T) {
		s := &Server{
			startTime: time.Now().Add(-time.Minute),
			store:     store,
			dp:        &slowCountDP20464{},
			cluster:   mgr,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()

		start := time.Now()
		resp, err := s.GetStatus(ctx, &pb.GetStatusRequest{})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("GetStatus(slow walk) err = %v, want nil (elapsed=%v)", err, elapsed)
		}
		if !resp.DataplaneLoaded || resp.ClusterRole != "primary" || resp.SessionCount != 0 {
			t.Fatalf("GetStatus(slow walk) = %+v, want DataplaneLoaded=true, ClusterRole=primary, SessionCount=0", resp)
		}
		if elapsed >= 450*time.Millisecond {
			t.Errorf("GetStatus(slow walk) took %v, expected sub-budget degrade well before 500ms caller deadline", elapsed)
		}
		if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("SessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("caller_cancel_still_fails_closed", func(t *testing.T) {
		s := &Server{
			startTime: time.Now().Add(-time.Minute),
			store:     store,
			dp:        &slowCountDP20464{},
			cluster:   mgr,
		}
		statusSessionCountBudget = 5 * time.Second
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		resp, err := s.GetStatus(ctx, &pb.GetStatusRequest{})
		if resp != nil || status.Code(err) != codes.Canceled {
			t.Fatalf("GetStatus(caller cancel) = (%v, %v), want (nil, Canceled)", resp, err)
		}
		if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("SessionWalkLimiter leaked %d slot(s)", got)
		}
	})
}
