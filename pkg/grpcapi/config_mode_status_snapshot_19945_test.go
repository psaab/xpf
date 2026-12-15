package grpcapi

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestGetConfigModeStatusAtomicSnapshot_19945 pins #19945 on gRPC
// GetConfigModeStatus: concurrent enter/edit/exit activity must never observe
// {InConfigMode: false, Dirty: true}, while legitimate pending confirmation
// after exit remains visible.
func TestGetConfigModeStatusAtomicSnapshot_19945(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	srv := &Server{store: store}

	if err := store.EnterConfigureSession("grpc-19945"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.SetFromInputAs("grpc-19945", "system host-name grpc-confirm-19945"); err != nil {
		t.Fatalf("SetFromInputAs: %v", err)
	}
	if _, err := store.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	store.ExitConfigureSession("grpc-19945")
	resp, err := srv.GetConfigModeStatus(context.Background(), &pb.GetConfigModeStatusRequest{})
	if err != nil {
		t.Fatalf("GetConfigModeStatus: %v", err)
	}
	if resp.GetInConfigMode() || resp.GetDirty() || !resp.GetConfirmPending() {
		t.Fatalf("post-exit confirm status = {mode=%v dirty=%v confirm=%v}, want {false false true}",
			resp.GetInConfigMode(), resp.GetDirty(), resp.GetConfirmPending())
	}
	if err := store.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			if err := store.EnterConfigureSession("grpc-race"); err != nil {
				continue
			}
			_ = store.SetFromInputAs("grpc-race", "system host-name grpc-race-19945")
			store.ExitConfigureSession("grpc-race")
		}
		close(stop)
	}()

	for {
		select {
		case <-stop:
			wg.Wait()
			return
		default:
			st, err := srv.GetConfigModeStatus(context.Background(), &pb.GetConfigModeStatusRequest{})
			if err != nil {
				t.Fatalf("GetConfigModeStatus: %v", err)
			}
			if !st.GetInConfigMode() && st.GetDirty() {
				t.Fatalf("gRPC GetConfigModeStatus returned torn tuple: mode=%v dirty=%v confirm=%v",
					st.GetInConfigMode(), st.GetDirty(), st.GetConfirmPending())
			}
		}
	}
}
