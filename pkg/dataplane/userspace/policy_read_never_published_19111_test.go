package userspace

import (
	"errors"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestManagerPolicyReadNeverPublishedLifecycle19111 pins the #19111 lifetime
// authority state machine on Manager and its LegacyDataPlaneAdapter forwarder:
//   - A fresh Manager has never published (true), including after known
//     in-band rejections or known-unsent failures.
//   - A lost-ACK / unknown-outcome apply flips PolicyReadNeverPublished to
//     false so #12515 fails closed.
//   - A successful publish (including deferWorkers=true where appliedSnapshot
//     stays nil until NotifyLinkCycle) latches hasPublishedSnapshot=true so
//     PolicyReadNeverPublished stays false for the rest of the Manager's
//     lifetime, even across resetAfterHelperGoneLocked.
func TestManagerPolicyReadNeverPublishedLifecycle19111(t *testing.T) {
	t.Run("fresh_and_known_failures_stay_never_published", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		if m.PolicyReadConfig() != nil {
			t.Fatalf("fresh PolicyReadConfig = %p, want nil", m.PolicyReadConfig())
		}
		if !m.PolicyReadNeverPublished() || !adapter.PolicyReadNeverPublished() {
			t.Fatalf("fresh PolicyReadNeverPublished = (%v, %v), want (true, true)",
				m.PolicyReadNeverPublished(), adapter.PolicyReadNeverPublished())
		}

		m.mu.Lock()
		m.recordApplySnapshotOutcomeLocked(errHelperRejected)
		m.recordApplySnapshotOutcomeLocked(errRGProviderNotWired)
		m.mu.Unlock()
		if !m.PolicyReadNeverPublished() || !adapter.PolicyReadNeverPublished() {
			t.Fatalf("known-rejected/unsent failures cleared PolicyReadNeverPublished: (%v, %v)",
				m.PolicyReadNeverPublished(), adapter.PolicyReadNeverPublished())
		}
	})

	t.Run("first_publish_lost_ack_is_unknown_not_never_published", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)

		m.mu.Lock()
		m.recordApplySnapshotOutcomeLocked(errors.New("i/o timeout"))
		m.mu.Unlock()
		if m.PolicyReadConfig() != nil {
			t.Fatalf("lost-ACK PolicyReadConfig = %p, want nil", m.PolicyReadConfig())
		}
		if m.PolicyReadNeverPublished() || adapter.PolicyReadNeverPublished() {
			t.Fatalf("lost-ACK PolicyReadNeverPublished = (%v, %v), want (false, false)",
				m.PolicyReadNeverPublished(), adapter.PolicyReadNeverPublished())
		}
	})

	t.Run("defer_workers_publish_is_published_even_with_nil_applied_config", func(t *testing.T) {
		m := New()
		cfg := &config.Config{}

		m.mu.Lock()
		m.deferWorkers = true
		m.lastSnapshot = &ConfigSnapshot{Generation: 1, Config: cfg}
		m.recordApplySnapshotOutcomeLocked(nil)
		m.publishedSnapshot = 1
		m.markAppliedSnapshotLocked()
		m.mu.Unlock()

		if m.PolicyReadConfig() != nil {
			t.Fatalf("deferWorkers PolicyReadConfig = %p, want nil before NotifyLinkCycle",
				m.PolicyReadConfig())
		}
		if m.PolicyReadNeverPublished() {
			t.Fatal("deferWorkers acknowledged publish reported PolicyReadNeverPublished=true, want false")
		}
	})

	t.Run("published_latch_survives_reset_after_helper_gone", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		cfg := &config.Config{}

		m.mu.Lock()
		m.lastSnapshot = &ConfigSnapshot{Generation: 1, Config: cfg}
		m.recordApplySnapshotOutcomeLocked(nil)
		m.publishedSnapshot = 1
		m.markAppliedSnapshotLocked()
		m.mu.Unlock()

		if m.PolicyReadConfig() != cfg {
			t.Fatalf("published PolicyReadConfig = %p, want %p", m.PolicyReadConfig(), cfg)
		}
		if m.PolicyReadNeverPublished() || adapter.PolicyReadNeverPublished() {
			t.Fatalf("published PolicyReadNeverPublished = (%v, %v), want (false, false)",
				m.PolicyReadNeverPublished(), adapter.PolicyReadNeverPublished())
		}

		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		m.mu.Unlock()

		if m.PolicyReadConfig() != nil {
			t.Fatalf("post-reset PolicyReadConfig = %p, want nil", m.PolicyReadConfig())
		}
		if m.PolicyReadNeverPublished() || adapter.PolicyReadNeverPublished() {
			t.Fatalf("post-reset PolicyReadNeverPublished = (%v, %v), want (false, false) (lifetime latch)",
				m.PolicyReadNeverPublished(), adapter.PolicyReadNeverPublished())
		}
	})

	t.Run("nil_manager_and_adapter_fail_closed", func(t *testing.T) {
		var nilMgr *Manager
		var nilAdapter *LegacyDataPlaneAdapter
		emptyAdapter := &LegacyDataPlaneAdapter{}
		if nilMgr.PolicyReadNeverPublished() ||
			nilAdapter.PolicyReadNeverPublished() ||
			emptyAdapter.PolicyReadNeverPublished() {
			t.Fatal("nil Manager/LegacyDataPlaneAdapter must return PolicyReadNeverPublished=false")
		}
	})
}
