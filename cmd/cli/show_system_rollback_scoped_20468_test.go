package main

import (
	"context"
	"reflect"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type scopedRollbackRecorder20468 struct {
	pb.BpfrxServiceClient
	rollbackReqs []*pb.ShowRollbackRequest
	compareReqs  []*pb.ShowCompareRequest
}

func (r *scopedRollbackRecorder20468) ShowRollback(
	_ context.Context, in *pb.ShowRollbackRequest, _ ...grpc.CallOption,
) (*pb.ShowRollbackResponse, error) {
	r.rollbackReqs = append(r.rollbackReqs, in)
	return &pb.ShowRollbackResponse{Output: "interfaces {\n}\n"}, nil
}

func (r *scopedRollbackRecorder20468) ShowCompare(
	_ context.Context, in *pb.ShowCompareRequest, _ ...grpc.CallOption,
) (*pb.ShowCompareResponse, error) {
	r.compareReqs = append(r.compareReqs, in)
	return &pb.ShowCompareResponse{Output: "[edit interfaces]\n+ ge-0/0/0;\n"}, nil
}

// TestRemoteScopedRollbackAndCompare20468 verifies #20468:
// remote CLI must honour `show system rollback <N> <path>` and
// `show system rollback <N> <path> | compare` for valid top-level config
// stanzas, forwarding Path to ShowRollback and ShowCompare, while continuing
// to reject non-stanza stray tokens before issuing any RPC.
func TestRemoteScopedRollbackAndCompare20468(t *testing.T) {
	t.Run("bare_scoped_rollback", func(t *testing.T) {
		rec := &scopedRollbackRecorder20468{}
		c := &ctl{client: rec}
		if err := c.handleShowSystem([]string{"rollback", "1", "interfaces", "ge-0/0/0"}); err != nil {
			t.Fatalf("handleShowSystem(rollback 1 interfaces ge-0/0/0): %v", err)
		}
		if len(rec.rollbackReqs) != 1 {
			t.Fatalf("ShowRollback calls = %d, want 1", len(rec.rollbackReqs))
		}
		req := rec.rollbackReqs[0]
		if req.GetN() != 1 || req.GetFormat() != pb.ConfigFormat_HIERARCHICAL || !reflect.DeepEqual(req.GetPath(), []string{"interfaces", "ge-0/0/0"}) {
			t.Fatalf("unexpected ShowRollbackRequest: N=%d fmt=%v path=%v", req.GetN(), req.GetFormat(), req.GetPath())
		}
	})

	t.Run("scoped_rollback_pipe_compare", func(t *testing.T) {
		rec := &scopedRollbackRecorder20468{}
		c := &ctl{client: rec}
		if err := c.handleShowSystem([]string{"rollback", "2", "security", "zones", "|", "compare"}); err != nil {
			t.Fatalf("handleShowSystem(rollback 2 security zones | compare): %v", err)
		}
		if len(rec.compareReqs) != 1 {
			t.Fatalf("ShowCompare calls = %d, want 1", len(rec.compareReqs))
		}
		req := rec.compareReqs[0]
		if req.GetRollbackN() != 2 || !req.GetActiveBaseline() || !reflect.DeepEqual(req.GetPath(), []string{"security", "zones"}) {
			t.Fatalf("unexpected ShowCompareRequest: N=%d active=%v path=%v", req.GetRollbackN(), req.GetActiveBaseline(), req.GetPath())
		}
	})

	t.Run("stray_non_stanza_tokens_still_rejected_before_rpc", func(t *testing.T) {
		for _, args := range [][]string{
			{"rollback", "1", "bogus"},
			{"rollback", "1", "bogus_compare_token"},
			{"rollback", "1", "display", "set"},
			{"rollback", "1", "bogus", "|", "compare"},
		} {
			rec := &scopedRollbackRecorder20468{}
			c := &ctl{client: rec}
			if err := c.handleShowSystem(args); err == nil {
				t.Errorf("handleShowSystem(%v) = nil, want rejection", args)
			}
			if len(rec.rollbackReqs) != 0 || len(rec.compareReqs) != 0 {
				t.Errorf("handleShowSystem(%v) issued unexpected RPC", args)
			}
		}
	})
}
