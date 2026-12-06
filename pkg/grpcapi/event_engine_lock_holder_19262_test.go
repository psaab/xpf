package grpcapi

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

type syntheticAddr19262 string

func (a syntheticAddr19262) Network() string { return "synthetic" }
func (a syntheticAddr19262) String() string  { return string(a) }

// #19262: a TagConn-tagged gRPC client that never entered configure mode must
// be refused across Set/Delete/Load/Rollback/CommitCheck/Commit/EnterConfigure
// while the event engine holds its reserved exclusive system config lock.
func TestGRPCClientRefusedDuringEventEngineSystemLock19262(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	holder, err := store.EnterConfigureSystem(configstore.EventEnginePrincipal)
	if err != nil {
		t.Fatalf("EnterConfigureSystem: %v", err)
	}
	defer store.ExitConfigureSession(holder)

	if err := store.SetFromInputAsPlantClass(holder, config.EventPlantClassSuperuser, "system host-name event-remediated"); err != nil {
		t.Fatalf("stage event remediation: %v", err)
	}
	before := store.ShowCandidateSet()

	var commitCalled bool
	srv := &Server{
		store: store,
		commitFn: func(context.Context, configstore.CommitAuthority, string) (*config.Config, error) {
			commitCalled = true
			return nil, nil
		},
	}
	statsH := &configLockStatsHandler{s: srv}
	connCtx := statsH.TagConn(ctxWithAuthorizedRoot(context.Background()), &stats.ConnTagInfo{})
	if sid := connSessionID(connCtx); !strings.HasPrefix(sid, "conn-") {
		t.Fatalf("TagConn connSessionID = %q, want conn-* prefix", sid)
	}

	checks := []struct {
		name string
		call func() error
	}{
		{"Set", func() error { _, e := srv.Set(connCtx, &pb.SetRequest{Input: "system host-name hijacked"}); return e }},
		{"Delete", func() error { _, e := srv.Delete(connCtx, &pb.DeleteRequest{Input: "system host-name"}); return e }},
		{"LoadMerge", func() error {
			_, e := srv.Load(connCtx, &pb.LoadRequest{Mode: "merge", Content: "set system host-name hijacked"})
			return e
		}},
		{"LoadOverride", func() error {
			_, e := srv.Load(connCtx, &pb.LoadRequest{Mode: "override", Content: "system { host-name hijacked; }"})
			return e
		}},
		{"LoadSet", func() error {
			_, e := srv.Load(connCtx, &pb.LoadRequest{Mode: "set", Content: "set system host-name hijacked"})
			return e
		}},
		{"Rollback0", func() error { _, e := srv.Rollback(connCtx, &pb.RollbackRequest{N: 0}); return e }},
		{"CommitCheck", func() error { _, e := srv.CommitCheck(connCtx, &pb.CommitCheckRequest{}); return e }},
		{"Commit", func() error { _, e := srv.Commit(connCtx, &pb.CommitRequest{}); return e }},
		{"EnterConfigure", func() error { _, e := srv.EnterConfigure(connCtx, &pb.EnterConfigureRequest{}); return e }},
	}
	for _, tc := range checks {
		err := tc.call()
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("gRPC %s during event-engine lock = %v (code=%v), want FailedPrecondition",
				tc.name, err, status.Code(err))
		}
	}
	if commitCalled {
		t.Fatal("gRPC Commit invoked commitFn while event engine held system lock")
	}

	// ExitConfigure from non-holder must not release the system lock.
	if _, err := srv.ExitConfigure(connCtx, &pb.ExitConfigureRequest{}); err != nil {
		t.Fatalf("ExitConfigure: %v", err)
	}
	if got, locked := store.ConfigHolder(); !locked || got != holder {
		t.Fatalf("ConfigHolder() after non-holder ExitConfigure = (%q, %v), want (%q, true)", got, locked, holder)
	}
	if after := store.ShowCandidateSet(); after != before {
		t.Fatalf("gRPC client mutated event-engine candidate:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestConnSessionIDCannotCollideWithSystemNamespace19262(t *testing.T) {
	var addr net.Addr = syntheticAddr19262(configstore.EventEngineHolderPrefix + "forged")
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: addr})
	got := connSessionID(ctx)
	if strings.HasPrefix(got, configstore.ReservedSystemHolderPrefix) {
		t.Fatalf("connSessionID(%q) = %q, must not share reserved prefix %q", addr, got, configstore.ReservedSystemHolderPrefix)
	}
}
