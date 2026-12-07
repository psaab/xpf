package grpcapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19488: server-side defense-in-depth over real gRPC connections. Even if a
// remote client bypasses CLI guards and sends a cross-mode EnterConfigure RPC
// on the SAME connection (shared -> exclusive or exclusive -> shared), both on
// a fresh lease and past the 10-minute idle lease, the server MUST reject it
// with FailedPrecondition (already in configuration mode), preserve the staged
// candidate so a subsequent Commit promotes it, and still allow a DIFFERENT
// connection to reclaim an actually expired idle lease.
//
// FAIL-ON-REVERT: removing the effectiveHolderLocked() check before
// reclaimStaleLockLocked in pkg/configstore/store_lock.go causes the stale
// cross-mode EnterConfigure RPC to return OK while wiping the staged candidate
// so Commit promotes an empty active config.

func TestGRPCEnterConfigureCrossModeSameConnPreservesCandidate19488(t *testing.T) {
	cases := []struct {
		name           string
		startExclusive bool
		stale          bool
	}{
		{"shared-to-exclusive/fresh", false, false},
		{"shared-to-exclusive/stale", false, true},
		{"exclusive-to-shared/fresh", true, false},
		{"exclusive-to-shared/stale", true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, dial := newLifecycleTestServer(t)
			srv.commitFn = func(_ context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error) {
				_, gen, err := srv.store.CompileCandidateGen()
				if err != nil {
					return nil, err
				}
				return srv.store.CommitWithDescriptionGenAs(authority, comment, gen)
			}

			c1, conn1 := dial(t)
			defer conn1.Close()

			ctx := context.Background()
			if _, err := c1.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: tc.startExclusive}); err != nil {
				t.Fatalf("initial EnterConfigure(exclusive=%v): %v", tc.startExclusive, err)
			}
			const stagedHost = "grpc-staged-19488"
			if _, err := c1.Set(ctx, &pb.SetRequest{Input: "system host-name " + stagedHost}); err != nil {
				t.Fatalf("Set: %v", err)
			}

			if tc.stale {
				if !srv.store.BackdateConfigLockForTesting(11 * time.Minute) {
					t.Fatal("BackdateConfigLockForTesting returned false")
				}
			}

			// Cross-mode EnterConfigure on the SAME connection must fail with
			// FailedPrecondition + already-in-configuration-mode message (not
			// "locked by another user") and preserve the staged candidate.
			_, err := c1.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: !tc.startExclusive})
			if err == nil {
				t.Fatal("cross-mode EnterConfigure on same connection succeeded; want FailedPrecondition")
			}
			if got := status.Code(err); got != codes.FailedPrecondition {
				t.Fatalf("status code = %v, want FailedPrecondition (err=%v)", got, err)
			}
			if !strings.Contains(err.Error(), "already in configuration mode") {
				t.Errorf("err = %q, want 'already in configuration mode'", err.Error())
			}
			if strings.Contains(err.Error(), "locked by another user") {
				t.Errorf("err = %q, must not report misleading 'locked by another user'", err.Error())
			}

			if !srv.store.IsDirty() {
				t.Fatal("cross-mode EnterConfigure wiped dirty candidate")
			}
			if srv.store.IsExclusiveLocked() != tc.startExclusive {
				t.Fatalf("IsExclusiveLocked() = %v, want %v", srv.store.IsExclusiveLocked(), tc.startExclusive)
			}

			// Commit on conn1 MUST promote the staged edit.
			if _, err := c1.Commit(ctx, &pb.CommitRequest{Comment: "commit-19488"}); err != nil {
				t.Fatalf("Commit after refused cross-mode EnterConfigure: %v", err)
			}
			if got := srv.store.ActiveConfig().System.HostName; got != stagedHost {
				t.Fatalf("ActiveConfig().System.HostName = %q, want %q (staged edits lost)", got, stagedHost)
			}
		})
	}
}

// Control: a DIFFERENT gRPC connection still gets ErrConfigLocked on a fresh
// lease and still reclaims an actually expired idle lease even after the
// original connection had a cross-mode re-entry refused.
func TestGRPCEnterConfigureDifferentConnIdleReclaimControl19488(t *testing.T) {
	srv, dial := newLifecycleTestServer(t)
	c1, conn1 := dial(t)
	defer conn1.Close()
	c2, conn2 := dial(t)
	defer conn2.Close()

	ctx := context.Background()
	if _, err := c1.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: false}); err != nil {
		t.Fatalf("c1 EnterConfigure: %v", err)
	}
	if _, err := c1.Set(ctx, &pb.SetRequest{Input: "system host-name conn1-19488"}); err != nil {
		t.Fatalf("c1 Set: %v", err)
	}

	// Fresh lease: c2 is refused with FailedPrecondition ("locked by another user").
	if _, err := c2.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: true}); err == nil {
		t.Fatal("c2 EnterConfigure on fresh lease succeeded; want FailedPrecondition")
	} else if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "locked by another user") {
		t.Fatalf("c2 fresh-lease err = %v, want FailedPrecondition with 'locked by another user'", err)
	}

	// Age past idle lease: c1's cross-mode attempt is refused without
	// refreshing the lease, so c2 can still reclaim the expired idle lease.
	if !srv.store.BackdateConfigLockForTesting(11 * time.Minute) {
		t.Fatal("BackdateConfigLockForTesting returned false")
	}
	if _, err := c1.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: true}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("c1 stale cross-mode err = %v, want FailedPrecondition", err)
	}
	if _, err := c2.EnterConfigure(ctx, &pb.EnterConfigureRequest{Exclusive: true}); err != nil {
		t.Fatalf("c2 reclaim of expired lease = %v, want nil", err)
	}
	if !srv.store.IsExclusiveLocked() {
		t.Fatal("c2 should hold exclusive lock after reclaiming expired lease")
	}
	if srv.store.IsDirty() {
		t.Fatal("c2 should start with clean candidate after reclaiming expired lease")
	}
}
