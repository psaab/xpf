package grpcapi

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func buildOversizedAddressBookConfig19956(n int, reverse bool) string {
	var b strings.Builder
	b.WriteString("security {\n    address-book {\n        global {\n")
	for i := 0; i < n; i++ {
		idx := i
		if reverse {
			idx = n - 1 - i
		}
		fmt.Fprintf(&b, "            address addr-%04d 10.%d.%d.1/32;\n", idx, (idx/250)%250, idx%250)
	}
	b.WriteString("        }\n    }\n}\n")
	return b.String()
}

// TestGRPCCommitOversizedReorderSurfacesFallbackNotice_19956 pins #19956 on the
// gRPC Commit transport: an oversized pure reorder must populate
// CommitResponse.Summary with the order-insensitive fallback notice, while an
// identical config keeps Summary empty.
func TestGRPCCommitOversizedReorderSurfacesFallbackNotice_19956(t *testing.T) {
	const n = 2100 // 2100*2100 = 4,410,000 > maxExactLCSCells (2^22)
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	fwd := buildOversizedAddressBookConfig19956(n, false)
	rev := buildOversizedAddressBookConfig19956(n, true)

	if err := store.LoadOverride(fwd); err != nil {
		t.Fatalf("LoadOverride fwd: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit baseline: %v", err)
	}

	srv := &Server{
		store: store,
		commitFn: func(_ context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitWithDescriptionGenAs(auth, comment, gen)
		},
	}

	// 1. Oversized pure reorder must report the fallback notice in Summary.
	if err := store.LoadOverride(rev); err != nil {
		t.Fatalf("LoadOverride rev: %v", err)
	}
	resp, err := srv.Commit(context.Background(), &pb.CommitRequest{})
	if err != nil {
		t.Fatalf("gRPC Commit oversized reorder: %v", err)
	}
	if !strings.Contains(resp.GetSummary(), "order-insensitive fallback") {
		t.Fatalf("gRPC CommitResponse.Summary = %q, want order-insensitive fallback notice", resp.GetSummary())
	}

	// 2. Identical config must keep CommitResponse.Summary empty.
	noopResp, err := srv.Commit(context.Background(), &pb.CommitRequest{})
	if err != nil {
		t.Fatalf("gRPC Commit identical: %v", err)
	}
	if noopResp.GetSummary() != "" {
		t.Fatalf("gRPC identical CommitResponse.Summary = %q, want empty", noopResp.GetSummary())
	}
}
