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
// during promotion, and apiServerConfig must wire both receipt hooks.
func TestDaemonRestCommitReceiptCapturesPromotedETag_19946(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	d := &Daemon{
		store:    store,
		applySem: semaphore.NewWeighted(1),
	}
	d.applyBodyForTest = func(*config.Config) {}

	cfg := d.apiServerConfig(nil)
	if cfg.CommitReceiptFn == nil || cfg.CommitConfirmedReceiptFn == nil {
		t.Fatalf("apiServerConfig must wire CommitReceiptFn and CommitConfirmedReceiptFn")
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
	wantA := store.ActiveETag()
	if receiptA.ETag == "" || receiptA.ETag != wantA {
		t.Fatalf("commit A receipt ETag = %q, want %q", receiptA.ETag, wantA)
	}

	// Commit-confirmed path must likewise populate receipt.ETag for the exact promoted tree.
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
	wantB := store.ActiveETag()
	if receiptB.ETag == "" || receiptB.ETag != wantB || receiptB.ETag == receiptA.ETag {
		t.Fatalf("commit-confirmed B receipt ETag = %q, want %q (distinct from %q)", receiptB.ETag, wantB, receiptA.ETag)
	}
	if err := store.ConfirmCommitPrincipalAs("rest-19946", "admin"); err != nil {
		t.Fatalf("ConfirmCommitPrincipalAs: %v", err)
	}
}
