package grpcapi

import (
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19480: after a `commit confirmed` times out, the gRPC ShowText
// `show system commit history` renderer must label the timed-out
// commit_confirmed row as rollback 1 (auto_rollback blank, restored active 0),
// and the gRPC ShowCompare / Rollback / ShowConfig RPC handlers must expose
// and restore the timed-out tree.
func TestShowCommitHistoryAndRollbackAfterConfirmTimeout19480(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := store.SetFromInput("system host-name base-grpc"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitWithDescription("set-base"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetFromInput("system host-name timedout-grpc"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitConfirmed(5); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.PromoteRollback(store.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback ok=false")
	}

	srv := &Server{store: store}
	var buf strings.Builder
	if err := srv.showCommitHistory(&buf); err != nil {
		t.Fatalf("showCommitHistory: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "<rollback pending>") {
		t.Errorf("history after timeout must not show <rollback pending>: %q", out)
	}
	var sawAutoBlank, sawConfirmedSlot1, sawBaseSlot0 bool
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		switch {
		case strings.Contains(line, "  auto_rollback  "):
			if strings.HasPrefix(line, "     ") {
				sawAutoBlank = true
			} else {
				t.Errorf("auto_rollback must have blank label, got %q", line)
			}
		case strings.Contains(line, "  commit_confirmed  "):
			if strings.HasPrefix(line, "   1  ") {
				sawConfirmedSlot1 = true
			} else {
				t.Errorf("timed-out commit_confirmed must have label 1, got %q", line)
			}
		case strings.Contains(line, "set-base"):
			if strings.HasPrefix(line, "   0  ") {
				sawBaseSlot0 = true
			} else {
				t.Errorf("restored set-base must have label 0, got %q", line)
			}
		}
	}
	if !sawAutoBlank || !sawConfirmedSlot1 || !sawBaseSlot0 {
		t.Fatalf("missing expected rows (autoBlank=%v confirmed1=%v base0=%v):\n%s",
			sawAutoBlank, sawConfirmedSlot1, sawBaseSlot0, out)
	}

	ctx := ctxWithAuthorizedRoot(ctxWithPeerUID(0))
	cmpResp, err := srv.ShowCompare(ctx, &pb.ShowCompareRequest{RollbackN: 1})
	if err != nil {
		t.Fatalf("gRPC ShowCompare(rollback 1): %v", err)
	}
	if strings.Contains(cmpResp.Output, "[no changes]") || !strings.Contains(cmpResp.Output, "timedout-grpc") {
		t.Fatalf("gRPC ShowCompare(rollback 1) = %q, want diff mentioning timedout-grpc", cmpResp.Output)
	}
	if _, err := srv.Rollback(ctx, &pb.RollbackRequest{N: 1}); err != nil {
		t.Fatalf("gRPC Rollback(1): %v", err)
	}
	cfgResp, err := srv.ShowConfig(ctx, &pb.ShowConfigRequest{Target: pb.ConfigTarget_CANDIDATE})
	if err != nil {
		t.Fatalf("gRPC ShowConfig(candidate): %v", err)
	}
	if !strings.Contains(cfgResp.Output, "host-name timedout-grpc") {
		t.Fatalf("gRPC Rollback(1) staged %q, want host-name timedout-grpc", cfgResp.Output)
	}
}
