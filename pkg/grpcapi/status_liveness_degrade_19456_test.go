package grpcapi

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const statusZonesConfig19456 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.0.2.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
        }
        security-zone untrust {
            interfaces {
                ge-0/0/1.0;
            }
        }
    }
}
`

// #19456: GetStatus is the remote CLI's startup liveness/cluster probe and
// the fabric peer probe. When the process-wide 4-slot SessionWalkLimiter is
// saturated by concurrent view-class session scans, GetStatus must still
// return liveness, config, and cluster facts — degrading SessionCount to 0
// without walking the session table — rather than failing ResourceExhausted.
//
// RED on pre-fix: GetStatus acquires SessionWalkLimiter before populating
// ClusterRole/ClusterNodeId and returns codes.ResourceExhausted at capacity.
func TestGetStatusDegradesSessionCountWhenSharedLimiterFull_19456(t *testing.T) {
	if diagcmd.SessionWalkLimiter.Cap() != diagcmd.MaxConcurrentSessionWalks {
		t.Fatalf("SessionWalkLimiter.Cap() = %d, want %d",
			diagcmd.SessionWalkLimiter.Cap(), diagcmd.MaxConcurrentSessionWalks)
	}
	if sessionWalkLimiter != diagcmd.SessionWalkLimiter {
		t.Fatal("grpcapi sessionWalkLimiter does not alias diagcmd.SessionWalkLimiter")
	}

	var releases []func()
	released := false
	releaseAll := func() {
		if released {
			return
		}
		released = true
		for _, r := range releases {
			r()
		}
	}
	t.Cleanup(releaseAll)

	for i := 0; i < diagcmd.MaxConcurrentSessionWalks; i++ {
		rel, err := diagcmd.SessionWalkLimiter.Acquire()
		if err != nil {
			t.Fatalf("acquire slot %d/%d on shared SessionWalkLimiter: %v",
				i+1, diagcmd.MaxConcurrentSessionWalks, err)
		}
		releases = append(releases, rel)
	}
	if got := diagcmd.SessionWalkLimiter.InFlight(); got != diagcmd.MaxConcurrentSessionWalks {
		t.Fatalf("InFlight() = %d, want %d", got, diagcmd.MaxConcurrentSessionWalks)
	}

	mgr := cluster.NewManager(1, 22)
	mgr.UpdateConfig(&config.ClusterConfig{
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
		},
	})
	mgr.SetGroupStateForTesting(0, cluster.StatePrimary)

	dp := &countBoundDP{Manager: dataplane.New(), v4: 11, v6: 7}
	s := &Server{
		startTime: time.Now().Add(-2 * time.Minute),
		store:     authzStore5278(t, statusZonesConfig19456),
		dp:        dp,
		cluster:   mgr,
	}

	refusalsBefore := diagcmd.SessionWalkLimiter.Refusals()
	resp, err := s.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus with 4/4 SessionWalkLimiter slots held: err = %v, want nil (degraded SessionCount)", err)
	}
	if !resp.DataplaneLoaded {
		t.Error("DataplaneLoaded = false, want true")
	}
	if !resp.ConfigLoaded {
		t.Error("ConfigLoaded = false, want true")
	}
	if resp.ZoneCount != 2 {
		t.Errorf("ZoneCount = %d, want 2", resp.ZoneCount)
	}
	if resp.Uptime == "" {
		t.Error("Uptime is empty, want non-empty duration")
	}
	if resp.ClusterRole != "primary" {
		t.Errorf("ClusterRole = %q, want %q", resp.ClusterRole, "primary")
	}
	if resp.ClusterNodeId != 1 {
		t.Errorf("ClusterNodeId = %d, want 1", resp.ClusterNodeId)
	}
	if resp.SessionCount != 0 {
		t.Errorf("SessionCount = %d while limiter saturated, want 0 (degraded)", resp.SessionCount)
	}
	if n := atomic.LoadInt32(&dp.countCalls); n != 0 {
		t.Errorf("SessionCount walked %d times while limiter saturated, want 0", n)
	}
	if got := diagcmd.SessionWalkLimiter.InFlight(); got != diagcmd.MaxConcurrentSessionWalks {
		t.Errorf("InFlight() after degraded GetStatus = %d, want %d", got, diagcmd.MaxConcurrentSessionWalks)
	}
	if got := diagcmd.SessionWalkLimiter.Refusals(); got != refusalsBefore+1 {
		t.Errorf("SessionWalkLimiter.Refusals() = %d, want %d", got, refusalsBefore+1)
	}

	// Verify secondary cluster role is also preserved while degraded.
	mgr.SetGroupStateForTesting(0, cluster.StateSecondary)
	resp, err = s.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus (secondary, saturated): %v", err)
	}
	if resp.ClusterRole != "secondary" || resp.ClusterNodeId != 1 {
		t.Errorf("ClusterRole/NodeId = (%q, %d), want (%q, 1)", resp.ClusterRole, resp.ClusterNodeId, "secondary")
	}

	// Once the scan slots free, GetStatus resumes returning the real live
	// SessionCount and releases its acquired slot cleanly.
	releaseAll()
	if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
		t.Fatalf("InFlight() after releaseAll = %d, want 0", got)
	}

	resp, err = s.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus after limiter release: %v", err)
	}
	if resp.SessionCount != 18 {
		t.Errorf("SessionCount after release = %d, want 18 (v4=11 + v6=7)", resp.SessionCount)
	}
	if resp.ClusterRole != "secondary" || resp.ClusterNodeId != 1 {
		t.Errorf("ClusterRole/NodeId after release = (%q, %d), want (%q, 1)", resp.ClusterRole, resp.ClusterNodeId, "secondary")
	}
	if n := atomic.LoadInt32(&dp.countCalls); n != 1 {
		t.Errorf("SessionCount walked %d times after release, want 1", n)
	}
	if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
		t.Errorf("SessionWalkLimiter leaked %d slot(s) after normal GetStatus", got)
	}
}

// #19456: an already-cancelled or expired GetStatus context must fail fast
// with Canceled/DeadlineExceeded even when the 4-slot SessionWalkLimiter is
// saturated — neither degrading to OK nor bumping SessionWalkLimiter.Refusals().
func TestGetStatusCancelledAndExpiredFailClosedUnderSaturation_19456(t *testing.T) {
	var releases []func()
	t.Cleanup(func() {
		for _, r := range releases {
			r()
		}
	})
	for i := 0; i < diagcmd.MaxConcurrentSessionWalks; i++ {
		rel, err := diagcmd.SessionWalkLimiter.Acquire()
		if err != nil {
			t.Fatalf("acquire slot %d/%d on shared SessionWalkLimiter: %v",
				i+1, diagcmd.MaxConcurrentSessionWalks, err)
		}
		releases = append(releases, rel)
	}

	dp := &countBoundDP{Manager: dataplane.New(), v4: 4, v6: 2}
	s := &Server{
		startTime: time.Now().Add(-time.Minute),
		store:     newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
		dp:        dp,
	}

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		refusalsBefore := diagcmd.SessionWalkLimiter.Refusals()

		resp, err := s.GetStatus(ctx, &pb.GetStatusRequest{})
		if resp != nil || status.Code(err) != codes.Canceled {
			t.Fatalf("GetStatus(canceled, saturated) = (%v, %v), want (nil, Canceled)", resp, err)
		}
		if n := atomic.LoadInt32(&dp.countCalls); n != 0 {
			t.Errorf("SessionCount walked %d times on canceled ctx, want 0", n)
		}
		if got := diagcmd.SessionWalkLimiter.Refusals(); got != refusalsBefore {
			t.Errorf("SessionWalkLimiter.Refusals() = %d, want %d (canceled ctx must not touch limiter)", got, refusalsBefore)
		}
	})

	t.Run("deadline_exceeded", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		refusalsBefore := diagcmd.SessionWalkLimiter.Refusals()

		resp, err := s.GetStatus(ctx, &pb.GetStatusRequest{})
		if resp != nil || status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("GetStatus(expired, saturated) = (%v, %v), want (nil, DeadlineExceeded)", resp, err)
		}
		if n := atomic.LoadInt32(&dp.countCalls); n != 0 {
			t.Errorf("SessionCount walked %d times on expired ctx, want 0", n)
		}
		if got := diagcmd.SessionWalkLimiter.Refusals(); got != refusalsBefore {
			t.Errorf("SessionWalkLimiter.Refusals() = %d, want %d (expired ctx must not touch limiter)", got, refusalsBefore)
		}
	})
}

type failingCountDP19456 struct {
	grpcRuntime
	err error
}

func (*failingCountDP19456) IsLoaded() bool { return true }

func (d *failingCountDP19456) SessionCountContext(context.Context) (int, int, error) {
	return 0, 0, d.err
}

// #19456/#20464: when SessionWalkLimiter is NOT saturated, a session-count
// walk error degrades SessionCount to 0 instead of failing GetStatus so
// CLI/SSH login probes remain available, and releases the acquired slot.
func TestGetStatusNonSaturatedCountErrorMapsInternal_19456(t *testing.T) {
	s := &Server{
		startTime: time.Now().Add(-time.Minute),
		store:     newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
		dp:        &failingCountDP19456{err: errors.New("bpf map read failed")},
	}

	resp, err := s.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil || resp == nil {
		t.Fatalf("GetStatus(non-saturated count error) = (%v, %v), want degraded response with nil err", resp, err)
	}
	if !resp.DataplaneLoaded || resp.SessionCount != 0 {
		t.Fatalf("GetStatus(non-saturated count error) = %+v, want DataplaneLoaded=true, SessionCount=0", resp)
	}
	if got := diagcmd.SessionWalkLimiter.InFlight(); got != 0 {
		t.Fatalf("SessionWalkLimiter leaked %d slot(s) after count error", got)
	}
}
