package daemon

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sync/semaphore"
)

// TestDaemonRestCommitReceiptCapturesPromotedETag_19946 pins #19946 across the
// daemon/store boundary: restCommitReceiptFn and restCommitConfirmedReceiptFn
// must return the exact promoted tree's ETag captured atomically under Store.mu
// during promotion — NOT re-read after apply — even if a competing promotion
// overwrites active before the callback returns. Also verifies apiServerConfig
// wires both receipt hooks.
func TestDaemonRestCommitReceiptCapturesPromotedETag_19946(t *testing.T) {
	const competingAfterA = "system {\n    host-name competing-after-a-19946;\n}\n"
	const competingAfterB = "system {\n    host-name competing-after-b-19946;\n}\n"

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	d := &Daemon{
		store:    store,
		applySem: semaphore.NewWeighted(1),
	}

	cfg := d.apiServerConfig(nil)
	if cfg.CommitReceiptFn == nil || cfg.CommitConfirmedReceiptFn == nil {
		t.Fatalf("apiServerConfig must wire CommitReceiptFn and CommitConfirmedReceiptFn")
	}

	// 1. Plain commit: capture promoted A's ETag inside applyBodyForTest, then
	// overwrite active via SyncApply so post-apply ActiveETag() holds competingAfterA.
	var wantA, afterA string
	d.applyBodyForTest = func(*config.Config) {
		wantA = store.ActiveETag()
		if _, err := store.SyncApply(competingAfterA, nil); err != nil {
			t.Errorf("competing SyncApply after A: %v", err)
		}
		afterA = store.ActiveETag()
	}

	if err := store.EnterConfigureSession("rest-19946"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.SetFromInputAs("rest-19946", "system host-name daemon-receipt-a"); err != nil {
		t.Fatalf("SetFromInputAs A: %v", err)
	}
	authA, err := store.AuthorizeCommitAs("rest-19946", "admin")
	if err != nil {
		t.Fatalf("AuthorizeCommitAs A: %v", err)
	}
	receiptA, err := d.restCommitReceiptFn()(context.Background(), authA, "commit A")
	if err != nil {
		t.Fatalf("restCommitReceiptFn A: %v", err)
	}
	if wantA == "" || afterA == "" || wantA == afterA {
		t.Fatalf("precondition failed: wantA=%q afterA=%q must be distinct non-empty ETags", wantA, afterA)
	}
	if receiptA.ETag != wantA {
		t.Fatalf("commit A receipt ETag = %q, want promoted A %q (must not read post-apply %q)", receiptA.ETag, wantA, afterA)
	}

	// 2. Commit-confirmed: same competing promotion during apply must not taint B's receipt.
	var wantB, afterB string
	d.applyBodyForTest = func(*config.Config) {
		wantB = store.ActiveETag()
		if _, err := store.SyncApply(competingAfterB, nil); err != nil {
			t.Errorf("competing SyncApply after B: %v", err)
		}
		afterB = store.ActiveETag()
	}

	if err := store.SetFromInputAs("rest-19946", "system host-name daemon-receipt-b"); err != nil {
		t.Fatalf("SetFromInputAs B: %v", err)
	}
	authB, err := store.AuthorizeCommitAs("rest-19946", "admin")
	if err != nil {
		t.Fatalf("AuthorizeCommitAs B: %v", err)
	}
	receiptB, err := d.restCommitConfirmedReceiptFn()(context.Background(), authB, 5)
	if err != nil {
		t.Fatalf("restCommitConfirmedReceiptFn B: %v", err)
	}
	if wantB == "" || afterB == "" || wantB == afterB {
		t.Fatalf("precondition failed: wantB=%q afterB=%q must be distinct non-empty ETags", wantB, afterB)
	}
	if receiptB.ETag != wantB || receiptB.ETag == receiptA.ETag {
		t.Fatalf("commit-confirmed B receipt ETag = %q, want promoted B %q (must not read post-apply %q)", receiptB.ETag, wantB, afterB)
	}
}
