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
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type scriptedStatusDP20691 struct {
	grpcRuntime
	loaded atomic.Bool
	calls  atomic.Int32
	mode   atomic.Int32 // 0=measured zero, 1=measured 5, 2=timeout, 3=error
}

func (d *scriptedStatusDP20691) IsLoaded() bool { return d.loaded.Load() }

func (d *scriptedStatusDP20691) SessionCountContext(ctx context.Context) (int, int, error) {
	d.calls.Add(1)
	switch d.mode.Load() {
	case 0:
		return 0, 0, nil
	case 1:
		return 3, 2, nil
	case 2:
		<-ctx.Done()
		return 0, 0, ctx.Err()
	default:
		return 0, 0, errors.New("map iteration aborted")
	}
}

// TestGetStatusSessionCountStatusDistinct20691 verifies that GetStatus encodes
// measured zero, measured non-zero, skipped (fabric probe + unloaded),
// sub-budget timeout, and unavailable (walk error + limiter saturation) with
// distinct SessionCountStatus enum values while preserving legacy SessionCount,
// fabric-probe zero latency, explicit caller cancellation, and legacy wire
// compatibility (#20691).
func TestGetStatusSessionCountStatusDistinct20691(t *testing.T) {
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

	dp := &scriptedStatusDP20691{}
	dp.loaded.Store(true)
	srv := &Server{
		startTime: time.Now().Add(-time.Minute),
		store:     store,
		dp:        dp,
		cluster:   mgr,
	}
	client := startTestGRPCClient20667(t, srv)

	// 1. Measured zero via wire round-trip.
	dp.mode.Store(0)
	measuredZero, err := client.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus(measured zero) err = %v", err)
	}
	if !measuredZero.GetDataplaneLoaded() || measuredZero.GetSessionCount() != 0 ||
		measuredZero.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_MEASURED {
		t.Fatalf("GetStatus(measured zero) = %+v, want SessionCount=0 Status=MEASURED", measuredZero)
	}

	// 2. Measured non-zero via wire round-trip.
	dp.mode.Store(1)
	measuredFive, err := client.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus(measured 5) err = %v", err)
	}
	if measuredFive.GetSessionCount() != 5 ||
		measuredFive.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_MEASURED {
		t.Fatalf("GetStatus(measured 5) = %+v, want SessionCount=5 Status=MEASURED", measuredFive)
	}

	// 3. Sub-budget timeout on the same loaded fake -> TIMEOUT, successful liveness.
	dp.mode.Store(2)
	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelTimeout()
	timedOut, err := client.GetStatus(timeoutCtx, &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus(timeout) err = %v", err)
	}
	if !timedOut.GetDataplaneLoaded() || timedOut.GetSessionCount() != 0 ||
		timedOut.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_TIMEOUT {
		t.Fatalf("GetStatus(timeout) = %+v, want SessionCount=0 Status=TIMEOUT", timedOut)
	}

	// 4. Walk error on the same loaded fake -> UNAVAILABLE, successful liveness.
	dp.mode.Store(3)
	failed, err := client.GetStatus(context.Background(), &pb.GetStatusRequest{})
	if err != nil {
		t.Fatalf("GetStatus(walk error) err = %v", err)
	}
	if !failed.GetDataplaneLoaded() || failed.GetSessionCount() != 0 ||
		failed.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_UNAVAILABLE {
		t.Fatalf("GetStatus(walk error) = %+v, want SessionCount=0 Status=UNAVAILABLE", failed)
	}

	// 5. Limiter saturation -> UNAVAILABLE, never calls SessionCountContext.
	var releases []func()
	for {
		rel, acqErr := diagcmd.SessionWalkLimiter.Acquire()
		if acqErr != nil {
			break
		}
		releases = append(releases, rel)
	}
	t.Cleanup(func() {
		for _, rel := range releases {
			rel()
		}
	})
	dp.mode.Store(0)
	beforeLimCalls := dp.calls.Load()
	saturated, err := client.GetStatus(context.Background(), &pb.GetStatusRequest{})
	for _, rel := range releases {
		rel()
	}
	releases = nil
	if err != nil {
		t.Fatalf("GetStatus(limiter saturated) err = %v", err)
	}
	if dp.calls.Load() != beforeLimCalls {
		t.Fatalf("limiter-saturated GetStatus still invoked SessionCountContext")
	}
	if saturated.GetSessionCount() != 0 ||
		saturated.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_UNAVAILABLE {
		t.Fatalf("GetStatus(limiter saturated) = %+v, want SessionCount=0 Status=UNAVAILABLE", saturated)
	}

	// 6. Skipped: fabric probe (zero walk calls, zero delay).
	dp.mode.Store(2) // would block if called!
	beforeFabricCalls := dp.calls.Load()
	fabricCtx := withFabricAuthUnaryContext(context.Background())
	fabricStart := time.Now()
	fabricResp, err := srv.GetStatus(fabricCtx, &pb.GetStatusRequest{})
	fabricDur := time.Since(fabricStart)
	if err != nil {
		t.Fatalf("GetStatus(fabric probe) err = %v", err)
	}
	if dp.calls.Load() != beforeFabricCalls {
		t.Fatalf("fabric probe GetStatus invoked SessionCountContext")
	}
	if fabricDur >= 30*time.Millisecond {
		t.Fatalf("fabric probe GetStatus took %v, expected immediate return", fabricDur)
	}
	if fabricResp.GetSessionCount() != 0 ||
		fabricResp.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_SKIPPED {
		t.Fatalf("GetStatus(fabric probe) = %+v, want SessionCount=0 Status=SKIPPED", fabricResp)
	}

	// 7. Skipped: unloaded dataplane.
	dp.loaded.Store(false)
	unloadedResp, err := client.GetStatus(context.Background(), &pb.GetStatusRequest{})
	dp.loaded.Store(true)
	if err != nil {
		t.Fatalf("GetStatus(unloaded) err = %v", err)
	}
	if unloadedResp.GetDataplaneLoaded() || unloadedResp.GetSessionCount() != 0 ||
		unloadedResp.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_SKIPPED {
		t.Fatalf("GetStatus(unloaded) = %+v, want DataplaneLoaded=false Status=SKIPPED", unloadedResp)
	}

	// 8. Explicit caller cancellation still fails closed with codes.Canceled.
	dp.mode.Store(2)
	statusSessionCountBudget = 5 * time.Second
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	if resp, err := srv.GetStatus(cancelCtx, &pb.GetStatusRequest{}); resp != nil || status.Code(err) != codes.Canceled {
		t.Fatalf("GetStatus(caller cancel) = (%v, %v), want (nil, Canceled)", resp, err)
	}

	// 9. Distinctness check across the four zero-count states.
	if measuredZero.GetSessionCountStatus() == fabricResp.GetSessionCountStatus() ||
		measuredZero.GetSessionCountStatus() == timedOut.GetSessionCountStatus() ||
		measuredZero.GetSessionCountStatus() == failed.GetSessionCountStatus() ||
		fabricResp.GetSessionCountStatus() == timedOut.GetSessionCountStatus() ||
		fabricResp.GetSessionCountStatus() == failed.GetSessionCountStatus() ||
		timedOut.GetSessionCountStatus() == failed.GetSessionCountStatus() {
		t.Fatalf("expected four distinct statuses, got measured=%v skipped=%v timeout=%v failed=%v",
			measuredZero.GetSessionCountStatus(), fabricResp.GetSessionCountStatus(),
			timedOut.GetSessionCountStatus(), failed.GetSessionCountStatus())
	}

	// 10. Legacy wire compatibility: response without field 8 unmarshals to UNSPECIFIED.
	legacyWire, err := proto.Marshal(&pb.GetStatusResponse{
		Uptime:          "1m0s",
		DataplaneLoaded: true,
		SessionCount:    0,
	})
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	var decoded pb.GetStatusResponse
	if err := proto.Unmarshal(legacyWire, &decoded); err != nil {
		t.Fatalf("unmarshal legacy: %v", err)
	}
	if decoded.GetSessionCountStatus() != pb.SessionCountStatus_SESSION_COUNT_STATUS_UNSPECIFIED ||
		decoded.GetSessionCount() != 0 || !decoded.GetDataplaneLoaded() {
		t.Fatalf("legacy decode = %+v, want UNSPECIFIED with legacy fields intact", &decoded)
	}
}
