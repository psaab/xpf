package grpcapi

import (
	"context"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestGetConfigModeStatusSessionScoped20369 verifies #20369:
// GetConfigModeStatus reports InConfigMode and Dirty strictly for the caller's
// connection session (connSessionID). When session A loses its config lock and
// session B enters configure mode and stages dirty edits, session A immediately
// observes InConfigMode=false and Dirty=false so the remote CLI returns to
// operational mode before rendering B's candidate or warning on B's edits,
// while session B observes InConfigMode=true and Dirty=true.
func TestGetConfigModeStatusSessionScoped20369(t *testing.T) {
	srv, dial := newLifecycleTestServer(t)

	cA, connA := dial(t)
	defer connA.Close()
	cB, connB := dial(t)
	defer connB.Close()

	ctx := context.Background()

	// Session A enters configure mode and stages a dirty edit.
	if _, err := cA.EnterConfigure(ctx, &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("session A EnterConfigure: %v", err)
	}
	if _, err := cA.Set(ctx, &pb.SetRequest{Input: "set system host-name session-a"}); err != nil {
		t.Fatalf("session A Set: %v", err)
	}

	stA, err := cA.GetConfigModeStatus(ctx, &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("session A GetConfigModeStatus: %v", err)
	}
	if !stA.GetInConfigMode() || !stA.GetDirty() {
		t.Fatalf("session A (owner) status = {inConfig=%v dirty=%v}, want {true true}",
			stA.GetInConfigMode(), stA.GetDirty())
	}

	// Session B (not the holder) must NOT observe A's InConfigMode or Dirty.
	stB, err := cB.GetConfigModeStatus(ctx, &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("session B GetConfigModeStatus: %v", err)
	}
	if stB.GetInConfigMode() || stB.GetDirty() {
		t.Fatalf("session B (non-owner) status = {inConfig=%v dirty=%v}, want {false false}",
			stB.GetInConfigMode(), stB.GetDirty())
	}

	// Evict A (as on idle-lease reclaim or clear-config-lock) and let B take
	// configure mode and stage its own dirty edit.
	srv.store.ForceExitConfigure()
	if _, err := cB.EnterConfigure(ctx, &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("session B EnterConfigure after eviction: %v", err)
	}
	if _, err := cB.Set(ctx, &pb.SetRequest{Input: "set system host-name session-b"}); err != nil {
		t.Fatalf("session B Set: %v", err)
	}

	// Evicted session A must now observe InConfigMode=false and Dirty=false.
	stA, err = cA.GetConfigModeStatus(ctx, &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("evicted session A GetConfigModeStatus: %v", err)
	}
	if stA.GetInConfigMode() || stA.GetDirty() {
		t.Fatalf("evicted session A saw successor's config state {inConfig=%v dirty=%v}, want {false false}",
			stA.GetInConfigMode(), stA.GetDirty())
	}

	// Successor session B observes its own InConfigMode=true and Dirty=true.
	stB, err = cB.GetConfigModeStatus(ctx, &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("successor session B GetConfigModeStatus: %v", err)
	}
	if !stB.GetInConfigMode() || !stB.GetDirty() {
		t.Fatalf("successor session B status = {inConfig=%v dirty=%v}, want {true true}",
			stB.GetInConfigMode(), stB.GetDirty())
	}
}
