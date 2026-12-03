package grpcapi

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19071: a config-lock-held refusal on Commit (and sibling config-mutation
// RPCs) must return codes.FailedPrecondition — matching EnterConfigure — NOT
// codes.PermissionDenied, which is reserved strictly for authorization denials.
//
// Previously configMutationStatus and ConfirmCommit mapped
// configstore.ErrConfigLockedByOther to codes.PermissionDenied, making a
// lock-holder refusal indistinguishable from an RBAC authz denial (the root
// cause of #19049's 5278 root-arm misclassification after #14990).
//
// FAIL-ON-REVERT: reverting ErrConfigLockedByOther in configMutationStatus or
// ConfirmCommit back to codes.PermissionDenied makes every lock-holder cell
// below RED with PermissionDenied instead of FailedPrecondition.

func TestConfigLockHeldVsAuthzStatus_19071(t *testing.T) {
	usePasswdFixture5278(t)

	store := authzStore5278(t, authzConfig5278)

	var mu sync.Mutex
	nextUID := uint32(authzUIDSuperuser)
	resolver := func(net.Addr, net.Addr) authz.PeerIdentity {
		mu.Lock()
		defer mu.Unlock()
		return authz.PeerIdentity{UID: nextUID, OK: true, Local: true}
	}
	dialAs := func(addr string, uid uint32) pb.BpfrxServiceClient {
		t.Helper()
		mu.Lock()
		nextUID = uid
		mu.Unlock()
		client := dialPrimary(t, addr)
		// Force the TCP accept + TagConn lookup to complete under `uid` before
		// another caller mutates nextUID.
		_, _ = client.GetStatus(callCtx(t), &pb.GetStatusRequest{})
		return client
	}

	s := NewServer("127.0.0.1:0", Config{
		Store:        store,
		PeerLookupFn: resolver,
		CommitFn: func(_ context.Context, a configstore.CommitAuthority, comment string) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitWithDescriptionGenAs(a, comment, gen)
		},
		CommitConfirmedFn: func(_ context.Context, a configstore.CommitAuthority, minutes int) (*config.Config, error) {
			_, gen, err := store.CompileCandidateGen()
			if err != nil {
				return nil, err
			}
			return store.CommitConfirmedGenAs(a, minutes, gen)
		},
	})
	addr := serveAndWait(t, s)

	holder := dialAs(addr, authzUIDSuperuser)
	otherAuthed := dialAs(addr, authzUIDSuperuser)
	unauthed := dialAs(addr, authzUIDReadOnly)
	ctx := callCtx(t)

	assertLockRefusal := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: succeeded, want FailedPrecondition", what)
		}
		got := status.Code(err)
		if got == codes.PermissionDenied {
			t.Fatalf("%s: returned PermissionDenied (%v) — indistinguishable from an authz denial (#19071); want FailedPrecondition", what, err)
		}
		if got != codes.FailedPrecondition {
			t.Fatalf("%s: code = %v (%v), want FailedPrecondition", what, got, err)
		}
	}

	assertAuthzDenial := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: succeeded, want PermissionDenied", what)
		}
		got := status.Code(err)
		if got == codes.FailedPrecondition {
			t.Fatalf("%s: returned FailedPrecondition (%v) — authz denial must stay PermissionDenied (#19071)", what, err)
		}
		if got != codes.PermissionDenied {
			t.Fatalf("%s: code = %v (%v), want PermissionDenied", what, got, err)
		}
	}

	// 1. Bare Commit / CommitConfirmed by an authorized caller that does NOT
	// hold the lock (exact #14990 / #19049 shape): FailedPrecondition, NOT
	// PermissionDenied.
	t.Run("UnheldBareCommitIsFailedPrecondition", func(t *testing.T) {
		_, err := otherAuthed.Commit(ctx, &pb.CommitRequest{})
		assertLockRefusal("authorized bare Commit without lock", err)

		_, err = otherAuthed.CommitConfirmed(ctx, &pb.CommitConfirmedRequest{Minutes: 5})
		assertLockRefusal("authorized bare CommitConfirmed without lock", err)
	})

	// 2. Unauthorized caller (read-only) with no lock held: PermissionDenied,
	// NOT FailedPrecondition.
	t.Run("UnauthorizedCallerUnheldIsPermissionDenied", func(t *testing.T) {
		_, err := unauthed.EnterConfigure(ctx, &pb.EnterConfigureRequest{})
		assertAuthzDenial("read-only EnterConfigure (unheld)", err)

		_, err = unauthed.Commit(ctx, &pb.CommitRequest{})
		assertAuthzDenial("read-only Commit (unheld)", err)

		_, err = unauthed.CommitConfirmed(ctx, &pb.CommitConfirmedRequest{Minutes: 5})
		assertAuthzDenial("read-only CommitConfirmed (unheld)", err)

		_, err = unauthed.ConfirmCommit(ctx, &pb.ConfirmCommitRequest{})
		assertAuthzDenial("read-only ConfirmCommit (unheld)", err)

		_, err = unauthed.CommitCheck(ctx, &pb.CommitCheckRequest{})
		assertAuthzDenial("read-only CommitCheck (unheld)", err)

		_, err = unauthed.Set(ctx, &pb.SetRequest{Input: "system host-name nope"})
		assertAuthzDenial("read-only Set (unheld)", err)

		_, err = unauthed.Delete(ctx, &pb.DeleteRequest{Input: "system host-name"})
		assertAuthzDenial("read-only Delete (unheld)", err)

		_, err = unauthed.Load(ctx, &pb.LoadRequest{Mode: "set", Content: "set system host-name nope"})
		assertAuthzDenial("read-only Load (unheld)", err)

		_, err = unauthed.Rollback(ctx, &pb.RollbackRequest{N: 0})
		assertAuthzDenial("read-only Rollback (unheld)", err)
	})

	// Holder acquires the config lock and stages an edit.
	if _, err := holder.EnterConfigure(ctx, &pb.EnterConfigureRequest{}); err != nil {
		t.Fatalf("holder EnterConfigure: %v", err)
	}
	if _, err := holder.Set(ctx, &pb.SetRequest{Input: "system host-name held-19071"}); err != nil {
		t.Fatalf("holder Set: %v", err)
	}

	// 3. Lock held by session A -> authorized session B gets FailedPrecondition
	// (NOT PermissionDenied) on every config-lock-gated RPC.
	t.Run("LockHeldByAnotherSessionIsFailedPrecondition", func(t *testing.T) {
		_, err := otherAuthed.EnterConfigure(ctx, &pb.EnterConfigureRequest{})
		assertLockRefusal("otherAuthed EnterConfigure", err)

		_, err = otherAuthed.Set(ctx, &pb.SetRequest{Input: "system host-name intruder-19071"})
		assertLockRefusal("otherAuthed Set", err)

		_, err = otherAuthed.Delete(ctx, &pb.DeleteRequest{Input: "system host-name"})
		assertLockRefusal("otherAuthed Delete", err)

		_, err = otherAuthed.Load(ctx, &pb.LoadRequest{Mode: "set", Content: "set system host-name intruder-19071"})
		assertLockRefusal("otherAuthed Load set", err)

		_, err = otherAuthed.Load(ctx, &pb.LoadRequest{Mode: "override", Content: "system { host-name intruder-19071; }"})
		assertLockRefusal("otherAuthed Load override", err)

		_, err = otherAuthed.Rollback(ctx, &pb.RollbackRequest{N: 0})
		assertLockRefusal("otherAuthed Rollback", err)

		_, err = otherAuthed.CommitCheck(ctx, &pb.CommitCheckRequest{})
		assertLockRefusal("otherAuthed CommitCheck", err)

		_, err = otherAuthed.Commit(ctx, &pb.CommitRequest{})
		assertLockRefusal("otherAuthed Commit", err)

		_, err = otherAuthed.CommitConfirmed(ctx, &pb.CommitConfirmedRequest{Minutes: 5})
		assertLockRefusal("otherAuthed CommitConfirmed", err)
	})

	// 4. Unauthorized caller while lock is held by session A STILL gets
	// PermissionDenied (interceptor runs before handler/store lock check).
	t.Run("UnauthorizedCallerWhileLockHeldIsPermissionDenied", func(t *testing.T) {
		_, err := unauthed.Commit(ctx, &pb.CommitRequest{})
		assertAuthzDenial("read-only Commit (lock held)", err)

		_, err = unauthed.Set(ctx, &pb.SetRequest{Input: "system host-name nope"})
		assertAuthzDenial("read-only Set (lock held)", err)

		_, err = unauthed.EnterConfigure(ctx, &pb.EnterConfigureRequest{})
		assertAuthzDenial("read-only EnterConfigure (lock held)", err)
	})

	// 5. Same caller holding the lock succeeds on CommitCheck, Commit,
	// CommitConfirmed, and ConfirmCommit; while commit-confirmed is pending,
	// another authorized session's ConfirmCommit is refused FailedPrecondition
	// (NOT PermissionDenied).
	t.Run("HolderSucceedsAndConfirmCommitRefusesNonHolder", func(t *testing.T) {
		if _, err := holder.CommitCheck(ctx, &pb.CommitCheckRequest{}); err != nil {
			t.Fatalf("holder CommitCheck: %v", err)
		}
		if _, err := holder.Commit(ctx, &pb.CommitRequest{}); err != nil {
			t.Fatalf("holder Commit: %v", err)
		}
		if got := store.ActiveConfig().System.HostName; got != "held-19071" {
			t.Fatalf("active host-name = %q, want held-19071", got)
		}

		// Stage a second change and commit-confirmed so a confirm window is pending.
		if _, err := holder.Set(ctx, &pb.SetRequest{Input: "system host-name confirmed-19071"}); err != nil {
			t.Fatalf("holder Set (for commit-confirmed): %v", err)
		}
		if _, err := holder.CommitConfirmed(ctx, &pb.CommitConfirmedRequest{Minutes: 10}); err != nil {
			t.Fatalf("holder CommitConfirmed: %v", err)
		}
		if !store.IsConfirmPending() {
			t.Fatal("premise: confirm window must be pending")
		}

		// Non-holder authorized caller cannot ConfirmCommit -> FailedPrecondition.
		_, err := otherAuthed.ConfirmCommit(ctx, &pb.ConfirmCommitRequest{})
		assertLockRefusal("otherAuthed ConfirmCommit", err)

		// Unauthorized caller cannot ConfirmCommit -> PermissionDenied.
		_, err = unauthed.ConfirmCommit(ctx, &pb.ConfirmCommitRequest{})
		assertAuthzDenial("read-only ConfirmCommit (pending)", err)

		// Holder confirms its own window -> succeeds.
		if _, err := holder.ConfirmCommit(ctx, &pb.ConfirmCommitRequest{}); err != nil {
			t.Fatalf("holder ConfirmCommit: %v", err)
		}
		if store.IsConfirmPending() {
			t.Fatal("holder ConfirmCommit must clear the pending window")
		}
		if got := store.ActiveConfig().System.HostName; got != "confirmed-19071" {
			t.Fatalf("active host-name = %q, want confirmed-19071", got)
		}
		if cand := store.ShowCandidateSetRedacted(nil); strings.Contains(cand, "intruder-19071") {
			t.Fatalf("intruder mutation leaked into candidate: %q", cand)
		}
	})
}
