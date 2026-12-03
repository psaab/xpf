package userspace

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestXSKLivenessProvenLifecycle19118 pins the #19118 lock-free XSK liveness
// accessor on Manager and its LegacyDataPlaneAdapter forwarder:
//   - nil Manager/adapter and a fresh Manager fail closed (false);
//   - all conjunction terms (proc != nil && proc.Process != nil &&
//     publishedSnapshot != 0 && xskLivenessProven && !xskLivenessFailed) are
//     required;
//   - resetAfterHelperGoneLocked clears the mirror back to false;
//   - XSKLivenessProven() never waits on m.mu.
func TestXSKLivenessProvenLifecycle19118(t *testing.T) {
	t.Run("nil_and_fresh_fail_closed", func(t *testing.T) {
		var nilMgr *Manager
		var nilAdapter *LegacyDataPlaneAdapter
		emptyAdapter := &LegacyDataPlaneAdapter{}
		if nilMgr.XSKLivenessProven() || nilAdapter.XSKLivenessProven() || emptyAdapter.XSKLivenessProven() {
			t.Fatal("nil Manager/LegacyDataPlaneAdapter must report XSKLivenessProven=false")
		}
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		if m.XSKLivenessProven() || adapter.XSKLivenessProven() {
			t.Fatalf("fresh XSKLivenessProven = (%v, %v), want (false, false)",
				m.XSKLivenessProven(), adapter.XSKLivenessProven())
		}
	})

	t.Run("conjunction_terms_and_reset", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		liveProc := &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}

		for _, tc := range []struct {
			name   string
			proc   *exec.Cmd
			pubGen uint64
			proven bool
			failed bool
			want   bool
		}{
			{"missing_proc", nil, 1, true, false, false},
			{"proc_without_os_process", &exec.Cmd{}, 1, true, false, false},
			{"no_published_snapshot", liveProc, 0, true, false, false},
			{"not_proven", liveProc, 1, false, false, false},
			{"proven_and_failed", liveProc, 1, true, true, false},
			{"all_terms_satisfied", liveProc, 1, true, false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m.mu.Lock()
				m.proc = tc.proc
				m.publishedSnapshot = tc.pubGen
				m.xskLivenessProven = tc.proven
				m.xskLivenessFailed = tc.failed
				m.publishXSKLivenessProvenLocked()
				m.mu.Unlock()
				if gotM, gotA := m.XSKLivenessProven(), adapter.XSKLivenessProven(); gotM != tc.want || gotA != tc.want {
					t.Fatalf("%s: XSKLivenessProven = (%v, %v), want (%v, %v)",
						tc.name, gotM, gotA, tc.want, tc.want)
				}
			})
		}

		// Ensure all_terms_satisfied is active, then resetAfterHelperGoneLocked clears it.
		m.mu.Lock()
		m.proc = liveProc
		m.publishedSnapshot = 2
		m.xskLivenessProven = true
		m.xskLivenessFailed = false
		m.publishXSKLivenessProvenLocked()
		m.mu.Unlock()
		if !m.XSKLivenessProven() {
			t.Fatal("precondition: XSKLivenessProven must be true before reset")
		}

		m.mu.Lock()
		m.resetAfterHelperGoneLocked()
		m.mu.Unlock()
		if m.XSKLivenessProven() || adapter.XSKLivenessProven() {
			t.Fatalf("post-reset XSKLivenessProven = (%v, %v), want (false, false)",
				m.XSKLivenessProven(), adapter.XSKLivenessProven())
		}
	})

	t.Run("lock_free_under_held_manager_mu", func(t *testing.T) {
		m := New()
		adapter := NewLegacyDataPlaneAdapter(m)
		m.mu.Lock()
		m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
		m.publishedSnapshot = 4
		m.xskLivenessProven = true
		m.xskLivenessFailed = false
		m.publishXSKLivenessProvenLocked()
		// Keep m.mu held while another goroutine reads through both Manager and adapter.
		done := make(chan bool, 1)
		go func() {
			done <- m.XSKLivenessProven() && adapter.XSKLivenessProven()
		}()
		select {
		case got := <-done:
			m.mu.Unlock()
			if !got {
				t.Fatal("XSKLivenessProven under held m.mu = false, want true")
			}
		case <-time.After(100 * time.Millisecond):
			m.mu.Unlock()
			<-done
			t.Fatal("XSKLivenessProven waited on Manager.mu; daemon gate paths must remain lock-free (#19118)")
		}
	})
}
