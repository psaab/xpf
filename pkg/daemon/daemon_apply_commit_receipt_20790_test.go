package daemon

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// TestDaemonApplyCommitBranchesOnReceiptSlot20790 pins #20790:
// slotless gRPC/event-engine commits call CommitWithDescriptionGenAs /
// CommitConfirmedGenAndConfirmAs (skipping active ETag formatting + HMAC
// under Store.mu), while receipt-slot REST commits call the *ReceiptAs twins
// and capture the exact atomic promoted ETag.
func TestDaemonApplyCommitBranchesOnReceiptSlot20790(t *testing.T) {
	t.Run("hasCommitReceiptSlot distinguishes slot presence", func(t *testing.T) {
		if hasCommitReceiptSlot(nil) {
			t.Fatal("nil context must not have a commit receipt slot")
		}
		if hasCommitReceiptSlot(context.Background()) {
			t.Fatal("plain context must not have a commit receipt slot")
		}
		if hasCommitReceiptSlot(withCommitReceiptSlot(context.Background(), nil)) {
			t.Fatal("nil *string slot must not count as an active receipt slot")
		}
		var etag string
		if !hasCommitReceiptSlot(withCommitReceiptSlot(context.Background(), &etag)) {
			t.Fatal("non-nil *string slot must report hasCommitReceiptSlot=true")
		}
	})

	t.Run("normal commit skips ETag when slotless and populates exact ETag with slot", func(t *testing.T) {
		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		d := &Daemon{store: store}
		auth := configstore.InternalCommitter()

		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.Set([]string{"system", "host-name", "slotless-1"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		_, gen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatalf("CompileCandidateGen: %v", err)
		}
		receipt, err := d.promoteCommitWithOptionalReceipt(context.Background(), auth, "grpc slotless", gen)
		if err != nil {
			t.Fatalf("promoteCommitWithOptionalReceipt(slotless): %v", err)
		}
		if receipt.Compiled == nil || receipt.Compiled.System.HostName != "slotless-1" {
			t.Fatalf("slotless commit did not promote expected config: %+v", receipt.Compiled)
		}
		if receipt.ETag != "" {
			t.Fatalf("#20790: slotless commit computed non-empty receipt ETag %q; want empty", receipt.ETag)
		}

		// Receipt-slot commit must compute and return the exact promoted active ETag.
		if err := store.Set([]string{"system", "host-name", "receipt-1"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		_, gen, err = store.CompileCandidateGen()
		if err != nil {
			t.Fatalf("CompileCandidateGen: %v", err)
		}
		var slot string
		ctxWithSlot := withCommitReceiptSlot(context.Background(), &slot)
		receipt, err = d.promoteCommitWithOptionalReceipt(ctxWithSlot, auth, "rest receipt", gen)
		if err != nil {
			t.Fatalf("promoteCommitWithOptionalReceipt(with slot): %v", err)
		}
		recordCommitReceiptETag(ctxWithSlot, receipt.ETag)
		wantETag := store.ActiveETag()
		if receipt.ETag == "" || receipt.ETag != wantETag || slot != wantETag {
			t.Fatalf("receipt commit ETag=(%q, slot=%q), want %q", receipt.ETag, slot, wantETag)
		}
	})

	t.Run("confirmed commit skips ETag when slotless and populates exact ETag with slot", func(t *testing.T) {
		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		d := &Daemon{store: store}
		auth := configstore.InternalCommitter()

		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.Set([]string{"system", "host-name", "base-conf"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("initial Commit: %v", err)
		}

		// Slotless commit confirmed.
		if err := store.Set([]string{"system", "host-name", "confirmed-slotless"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		_, gen, err := store.CompileCandidateGen()
		if err != nil {
			t.Fatalf("CompileCandidateGen: %v", err)
		}
		_, _, _, confirmGen := store.RollbackTargetForArm()
		receipt, err := d.promoteCommitConfirmedWithOptionalReceipt(context.Background(), auth, 5, gen, confirmGen)
		if err != nil {
			t.Fatalf("promoteCommitConfirmedWithOptionalReceipt(slotless): %v", err)
		}
		if receipt.Compiled == nil || receipt.Compiled.System.HostName != "confirmed-slotless" {
			t.Fatalf("slotless confirmed commit promoted unexpected config: %+v", receipt.Compiled)
		}
		if receipt.ETag != "" {
			t.Fatalf("#20790: slotless confirmed commit computed non-empty receipt ETag %q; want empty", receipt.ETag)
		}
		if err := store.ConfirmCommit(); err != nil {
			t.Fatalf("ConfirmCommit: %v", err)
		}

		// Receipt-slot commit confirmed.
		if err := store.Set([]string{"system", "host-name", "confirmed-receipt"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		_, gen, err = store.CompileCandidateGen()
		if err != nil {
			t.Fatalf("CompileCandidateGen: %v", err)
		}
		_, _, _, confirmGen = store.RollbackTargetForArm()
		var slot string
		ctxWithSlot := withCommitReceiptSlot(context.Background(), &slot)
		receipt, err = d.promoteCommitConfirmedWithOptionalReceipt(ctxWithSlot, auth, 5, gen, confirmGen)
		if err != nil {
			t.Fatalf("promoteCommitConfirmedWithOptionalReceipt(with slot): %v", err)
		}
		recordCommitReceiptETag(ctxWithSlot, receipt.ETag)
		wantETag := store.ActiveETag()
		if receipt.ETag == "" || receipt.ETag != wantETag || slot != wantETag {
			t.Fatalf("receipt confirmed commit ETag=(%q, slot=%q), want %q", receipt.ETag, slot, wantETag)
		}
		_ = store.ConfirmCommit()
	})
}
