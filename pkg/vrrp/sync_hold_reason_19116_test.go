package vrrp

import (
	"testing"
	"time"
)

func TestReleaseSyncHoldWithReason19116(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Stop)

	if m.ReleaseSyncHoldWithReason("peer-confirmed-absent") {
		t.Fatal("ReleaseSyncHoldWithReason must return false when sync hold is not active")
	}

	hookCalls := 0
	m.SetOnSyncHoldRelease(func() { hookCalls++ })
	m.SetSyncHold(time.Hour)
	if !m.InSyncHold() {
		t.Fatal("precondition: InSyncHold must be true")
	}

	if !m.ReleaseSyncHoldWithReason("peer-confirmed-absent") {
		t.Fatal("first ReleaseSyncHoldWithReason must return true")
	}
	if m.InSyncHold() {
		t.Fatal("InSyncHold must be false immediately after ReleaseSyncHoldWithReason")
	}
	if got := m.SyncHoldReason(); got != "peer-confirmed-absent" {
		t.Fatalf("SyncHoldReason = %q, want %q", got, "peer-confirmed-absent")
	}
	if hookCalls != 1 {
		t.Fatalf("onSyncHoldRelease calls = %d, want 1", hookCalls)
	}

	// Second release is an idempotent no-op and must not overwrite reason or re-fire hook.
	if m.ReleaseSyncHoldWithReason("other-reason") {
		t.Fatal("second ReleaseSyncHoldWithReason must return false")
	}
	if got := m.SyncHoldReason(); got != "peer-confirmed-absent" {
		t.Fatalf("SyncHoldReason overwritten to %q, want %q", got, "peer-confirmed-absent")
	}
	if hookCalls != 1 {
		t.Fatalf("onSyncHoldRelease calls = %d, want 1", hookCalls)
	}

	// Stop clears syncHold and refuses subsequent SetSyncHold / ReleaseSyncHoldWithReason.
	m.SetSyncHold(time.Hour)
	m.Stop()
	if m.InSyncHold() {
		t.Fatal("Stop must clear syncHold")
	}
	m.SetSyncHold(time.Hour)
	if m.InSyncHold() {
		t.Fatal("SetSyncHold after Stop must be a no-op")
	}
	if m.ReleaseSyncHoldWithReason("peer-confirmed-absent") {
		t.Fatal("ReleaseSyncHoldWithReason after Stop must return false")
	}
}
