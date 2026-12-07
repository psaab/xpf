package dhcpserver

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// statefulSystemd19385 models systemd unit active/inactive/failed state across
// sequential ApplyClusterCommit* calls without wall-clock sleeps.
type statefulSystemd19385 struct {
	mu      sync.Mutex
	active  map[string]bool
	limited map[string]bool
	failCmd string
	calls   []string
}

func newStatefulSystemd19385(initialActive map[string]bool) *statefulSystemd19385 {
	active := make(map[string]bool, len(initialActive))
	for k, v := range initialActive {
		active[k] = v
	}
	return &statefulSystemd19385{
		active:  active,
		limited: make(map[string]bool),
	}
}

func (s *statefulSystemd19385) run(args ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cmd := strings.Join(args, " ")
	s.calls = append(s.calls, cmd)
	if s.failCmd != "" && cmd == s.failCmd {
		return errors.New("systemctl " + cmd + ": injected failure")
	}
	if len(args) < 2 {
		return nil
	}
	switch args[0] {
	case "restart":
		if s.limited[args[1]] {
			return errors.New("start of the service was attempted too often")
		}
		s.active[args[1]] = true
	case "reset-failed":
		delete(s.limited, args[1])
	case "stop":
		s.active[args[1]] = false
	}
	return nil
}

func (s *statefulSystemd19385) isActive(unit string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active[unit]
}

func (s *statefulSystemd19385) snapshotCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func (s *statefulSystemd19385) resetCalls() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

func (s *statefulSystemd19385) setActive(unit string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active[unit] = on
}

func dualStackConfig19385(iface4, iface6 string) *config.DHCPServerConfig {
	return &config.DHCPServerConfig{
		DHCPLocalServer: v4Config(iface4).DHCPLocalServer,
		DHCPv6LocalServer: &config.DHCPLocalServerConfig{
			Groups: map[string]*config.DHCPServerGroup{
				"g6": {
					Name:       "g6",
					Interfaces: []string{iface6},
					Pools: []*config.DHCPPool{{
						Name:      "p6",
						Subnet:    "2001:db8:61::/64",
						RangeLow:  "2001:db8:61::100",
						RangeHigh: "2001:db8:61::200",
					}},
				},
			},
		},
	}
}

// TestApplyClusterCommitStartsInactiveAndFailedUnits19385 pins #19385 on
// dhcpserver.Manager: a non-nil ownership-filtered family starts an inactive
// or failed unit, active+unchanged bytes skip restart (#10896), nil families
// clear without starting, and lease-authority/shutdown fences stay intact.
func TestApplyClusterCommitStartsInactiveAndFailedUnits19385(t *testing.T) {
	t.Run("starts inactive v4 and v6 units and proves lease authority", func(t *testing.T) {
		dir := t.TempDir()
		sd := newStatefulSystemd19385(nil)
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			filepath.Join(dir, "kea6.conf"),
			sd.run,
			sd.isActive,
		)
		auth := LeaseApplyAuthority{
			Generation: 11,
			Scopes4:    []LeaseScopeAuthority{{Family: 4, CIDR: "10.0.1.0/24", RGID: 1, Served: true}},
			Scopes6:    []LeaseScopeAuthority{{Family: 6, CIDR: "2001:db8:61::/64", RGID: 1, Served: true}},
		}
		if err := m.ApplyClusterCommitWithLeaseAuthority(dualStackConfig19385("ge-0-0-1", "ge-0-0-1"), auth); err != nil {
			t.Fatalf("ApplyClusterCommitWithLeaseAuthority: %v", err)
		}
		if !sd.isActive(kea4Svc) || !sd.isActive(kea6Svc) {
			t.Fatalf("expected both Kea units active after cluster commit, active=%v calls=%v", sd.active, sd.snapshotCalls())
		}
		if m.AppliedGeneration(4) != 11 || m.AppliedGeneration(6) != 11 {
			t.Fatalf("AppliedGeneration = (%d, %d), want (11, 11)", m.AppliedGeneration(4), m.AppliedGeneration(6))
		}
		if m.ClaimApplyRetry(time.Now()) {
			t.Fatal("successful cluster commit must not arm applyFailed retry debt")
		}
	})

	t.Run("active unchanged skips restart but crashed unit restarts on same bytes", func(t *testing.T) {
		dir := t.TempDir()
		sd := newStatefulSystemd19385(nil)
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			filepath.Join(dir, "kea6.conf"),
			sd.run,
			sd.isActive,
		)
		cfg := v4Config("ge-0-0-1")

		// 1. Initial start from inactive.
		if err := m.ApplyClusterCommitWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 1}); err != nil {
			t.Fatalf("initial commit: %v", err)
		}
		if !sd.isActive(kea4Svc) {
			t.Fatalf("kea4 not started on initial commit; calls=%v", sd.snapshotCalls())
		}

		// 2. Healthy active + unchanged bytes -> NO restart (#10896).
		sd.resetCalls()
		if err := m.ApplyClusterCommitWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 2}); err != nil {
			t.Fatalf("unchanged active commit: %v", err)
		}
		if calls := sd.snapshotCalls(); len(calls) != 0 {
			t.Fatalf("active unchanged cluster commit must not restart Kea, got calls=%v", calls)
		}
		if got := m.AppliedGeneration(4); got != 2 {
			t.Fatalf("AppliedGeneration(4) after unchanged commit = %d, want 2", got)
		}

		// 3. Kea crashes/fails (unitIsActive returns active=false, err=nil for
		// both "inactive" and "failed"). Re-committing the EXACT same bytes
		// must restart Kea instead of hitting the unchanged-bytes short-circuit.
		sd.setActive(kea4Svc, false)
		sd.resetCalls()
		if err := m.ApplyClusterCommitWithLeaseAuthority(cfg, LeaseApplyAuthority{Generation: 3}); err != nil {
			t.Fatalf("recovery commit: %v", err)
		}
		if !sd.isActive(kea4Svc) || !calledWith(sd.snapshotCalls(), "restart "+kea4Svc) {
			t.Fatalf("crashed Kea was not restarted on cluster commit; active=%v calls=%v", sd.isActive(kea4Svc), sd.snapshotCalls())
		}
		if got := m.AppliedGeneration(4); got != 3 {
			t.Fatalf("AppliedGeneration(4) after recovery commit = %d, want 3", got)
		}
	})

	t.Run("recovers start-limited failed inactive unit via reset-failed", func(t *testing.T) {
		dir := t.TempDir()
		sd := newStatefulSystemd19385(nil)
		sd.limited[kea4Svc] = true
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			filepath.Join(dir, "kea6.conf"),
			sd.run,
			sd.isActive,
		)
		if err := m.ApplyClusterCommitWithLeaseAuthority(v4Config("ge-0-0-1"), LeaseApplyAuthority{Generation: 5}); err != nil {
			t.Fatalf("start-limited inactive cluster commit failed: %v (calls=%v)", err, sd.snapshotCalls())
		}
		if !sd.isActive(kea4Svc) || !calledWith(sd.snapshotCalls(), "reset-failed "+kea4Svc) {
			t.Fatalf("expected reset-failed recovery and active kea4, active=%v calls=%v", sd.isActive(kea4Svc), sd.snapshotCalls())
		}
		if got := m.AppliedGeneration(4); got != 5 {
			t.Fatalf("AppliedGeneration(4) = %d, want 5", got)
		}
	})

	t.Run("single surviving family starts owned family and clears unowned family", func(t *testing.T) {
		dir := t.TempDir()
		conf6 := filepath.Join(dir, "kea6.conf")
		if err := os.WriteFile(conf6, []byte("{}"), 0640); err != nil {
			t.Fatal(err)
		}
		sd := newStatefulSystemd19385(map[string]bool{kea6Svc: true})
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			conf6,
			sd.run,
			sd.isActive,
		)
		if err := m.ApplyClusterCommit(v4Config("ge-0-0-1")); err != nil {
			t.Fatalf("ApplyClusterCommit: %v", err)
		}
		if !sd.isActive(kea4Svc) {
			t.Fatalf("surviving v4 family must start; calls=%v", sd.snapshotCalls())
		}
		if sd.isActive(kea6Svc) || !calledWith(sd.snapshotCalls(), "stop "+kea6Svc) {
			t.Fatalf("unowned v6 family must be stopped; active6=%v calls=%v", sd.isActive(kea6Svc), sd.snapshotCalls())
		}
		if _, err := os.Stat(conf6); !os.IsNotExist(err) {
			t.Fatalf("unowned v6 config was not removed: %v", err)
		}
	})

	t.Run("restart failure on inactive unit fails closed and arms converger retry", func(t *testing.T) {
		dir := t.TempDir()
		sd := newStatefulSystemd19385(nil)
		sd.failCmd = "restart " + kea4Svc
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			filepath.Join(dir, "kea6.conf"),
			sd.run,
			sd.isActive,
		)
		auth := LeaseApplyAuthority{
			Generation: 9,
			Scopes4:    []LeaseScopeAuthority{{Family: 4, CIDR: "10.0.1.0/24", RGID: 1, Served: true}},
		}
		if err := m.ApplyClusterCommitWithLeaseAuthority(v4Config("ge-0-0-1"), auth); err == nil {
			t.Fatal("expected fail-closed error when inactive start fails")
		}
		gen, scopes, applied := m.LeaseAuthorityResult(4)
		if gen != 9 || applied || len(scopes) != 1 || scopes[0].Applied {
			t.Fatalf("failed inactive start must not prove authority: gen=%d scopes=%+v applied=%v", gen, scopes, applied)
		}
		if !m.ClaimApplyRetry(time.Now()) {
			t.Fatal("failed inactive start must arm ClaimApplyRetry for the #6535 converger")
		}
	})

	t.Run("shutdown latch prevents cluster commit from starting inactive unit", func(t *testing.T) {
		dir := t.TempDir()
		sd := newStatefulSystemd19385(nil)
		m := NewManagerForTesting(
			filepath.Join(dir, "kea4.conf"),
			filepath.Join(dir, "kea6.conf"),
			sd.run,
			sd.isActive,
		)
		if err := m.Shutdown(); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		sd.resetCalls()
		auth := LeaseApplyAuthority{
			Generation: 12,
			Scopes4:    []LeaseScopeAuthority{{Family: 4, CIDR: "10.0.1.0/24", RGID: 1, Served: true}},
		}
		if err := m.ApplyClusterCommitWithLeaseAuthority(v4Config("ge-0-0-1"), auth); err != nil {
			t.Fatalf("post-shutdown cluster commit: %v", err)
		}
		if sd.isActive(kea4Svc) || calledWith(sd.snapshotCalls(), "restart "+kea4Svc) {
			t.Fatalf("post-shutdown cluster commit must not start Kea; calls=%v", sd.snapshotCalls())
		}
		gen, scopes, applied := m.LeaseAuthorityResult(4)
		if gen != 12 || applied || len(scopes) != 1 || scopes[0].Served || scopes[0].Applied {
			t.Fatalf("post-shutdown cluster commit proved serving authority: gen=%d scopes=%+v applied=%v", gen, scopes, applied)
		}
	})
}
