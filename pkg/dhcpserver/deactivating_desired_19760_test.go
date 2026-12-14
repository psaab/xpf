package dhcpserver

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDeactivatingDesiredUnitNotTreatedHealthy19760(t *testing.T) {
	dir := t.TempDir()
	cfg := dualStackConfig19385("ge-0-0-1", "ge-0-0-1")

	var (
		mu          sync.Mutex
		states      = map[string]string{kea4Svc: "inactive", kea6Svc: "inactive"}
		calls       []string
		failRestart = map[string]bool{}
	)

	m := NewManagerForTesting(
		filepath.Join(dir, "kea4.conf"),
		filepath.Join(dir, "kea6.conf"),
		func(args ...string) error {
			mu.Lock()
			defer mu.Unlock()
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if len(args) >= 2 {
				action, svc := args[0], args[1]
				switch action {
				case "restart":
					if failRestart[svc] {
						return errors.New("restart failed while stopping")
					}
					states[svc] = "active"
				case "stop":
					states[svc] = "inactive"
				}
			}
			return nil
		},
		nil,
	)
	m.SetUnitStateForTesting(func(unit string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return states[unit], nil
	})

	// Initial apply brings both v4 and v6 active.
	auth1 := LeaseApplyAuthority{Generation: 1}
	if err := m.ApplyWithLeaseAuthority(cfg, auth1); err != nil {
		t.Fatalf("initial ApplyWithLeaseAuthority: %v", err)
	}
	if !m.IsRunning() {
		t.Fatal("expected IsRunning() == true when units are active")
	}

	// Control 1: stable active units with unchanged bytes skip restart.
	mu.Lock()
	calls = nil
	mu.Unlock()
	if err := m.ApplyWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 2}); err != nil {
		t.Fatalf("unchanged active ApplyWithLeaseAuthority: %v", err)
	}
	mu.Lock()
	if len(calls) != 0 {
		t.Fatalf("stable active unchanged apply issued systemctl calls %v, want none", calls)
	}
	mu.Unlock()

	// Scenario A: kea4Svc enters "deactivating" with no queued start; an
	// unchanged desired commit must restart it rather than skipping.
	mu.Lock()
	states[kea4Svc] = "deactivating"
	calls = nil
	mu.Unlock()
	if err := m.ApplyWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 3}); err != nil {
		t.Fatalf("deactivating desired ApplyWithLeaseAuthority: %v", err)
	}
	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	st4 := states[kea4Svc]
	mu.Unlock()
	if len(gotCalls) != 1 || gotCalls[0] != "restart "+kea4Svc {
		t.Fatalf("deactivating v4 apply calls = %v, want [restart %s]", gotCalls, kea4Svc)
	}
	if st4 != "active" {
		t.Fatalf("kea4Svc state = %q, want active after restart", st4)
	}

	// Scenario B: kea6Svc enters "deactivating" and restart fails transiently.
	// Apply must return error, publish applied=false for family 6, and arm
	// ClaimApplyRetry; IsRunning must not count a deactivating unit as running.
	mu.Lock()
	states[kea4Svc] = "deactivating"
	states[kea6Svc] = "deactivating"
	failRestart[kea6Svc] = true
	calls = nil
	mu.Unlock()
	if m.IsRunning() {
		t.Fatal("IsRunning() returned true when both units are deactivating")
	}
	mu.Lock()
	states[kea4Svc] = "active"
	mu.Unlock()
	if err := m.ApplyWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 4}); err == nil {
		t.Fatal("expected ApplyWithLeaseAuthority error when restarting deactivating kea6Svc fails")
	}
	if gen, _, applied := m.LeaseAuthorityResult(6); gen != 4 || applied {
		t.Fatalf("LeaseAuthorityResult(6) = (gen=%d, applied=%v), want (4, false)", gen, applied)
	}
	if !m.ClaimApplyRetry(time.Now().Add(time.Minute)) {
		t.Fatal("ClaimApplyRetry returned false after failed deactivating restart")
	}

	// Recovery: restart succeeds on retry and converges kea6Svc to active.
	mu.Lock()
	failRestart[kea6Svc] = false
	states[kea6Svc] = "inactive"
	calls = nil
	mu.Unlock()
	if err := m.ApplyWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 5}); err != nil {
		t.Fatalf("recovery ApplyWithLeaseAuthority: %v", err)
	}
	if gen, _, applied := m.LeaseAuthorityResult(6); gen != 5 || !applied {
		t.Fatalf("LeaseAuthorityResult(6) after recovery = (gen=%d, applied=%v), want (5, true)", gen, applied)
	}
	mu.Lock()
	if states[kea6Svc] != "active" {
		t.Fatalf("kea6Svc state = %q, want active after recovery", states[kea6Svc])
	}
	mu.Unlock()

	// Scenario C: an "activating" unit (including crashed SubState=auto-restart)
	// must NOT be treated as healthy on desired apply or by IsRunning().
	mu.Lock()
	states[kea4Svc] = "activating"
	states[kea6Svc] = "activating"
	calls = nil
	mu.Unlock()
	if m.IsRunning() {
		t.Fatal("IsRunning() returned true when both units are activating")
	}
	if err := m.ApplyWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 6}); err != nil {
		t.Fatalf("activating desired ApplyWithLeaseAuthority: %v", err)
	}
	mu.Lock()
	activatingCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(activatingCalls) != 2 || activatingCalls[0] != "restart "+kea4Svc || activatingCalls[1] != "restart "+kea6Svc {
		t.Fatalf("activating desired apply calls = %v, want restarts for both units", activatingCalls)
	}

	// Control 2: removal fencing still treats "deactivating" as active-for-stop.
	mu.Lock()
	states[kea4Svc] = "deactivating"
	states[kea6Svc] = "deactivating"
	calls = nil
	mu.Unlock()
	if err := m.Apply(nil); err != nil {
		t.Fatalf("Apply(nil) removal fencing: %v", err)
	}
	mu.Lock()
	stopCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(stopCalls) != 2 || stopCalls[0] != "stop "+kea4Svc || stopCalls[1] != "stop "+kea6Svc {
		t.Fatalf("removal fencing calls = %v, want stops for both deactivating units", stopCalls)
	}
}
