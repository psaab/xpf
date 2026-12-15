package dhcpserver

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func testDHCPv4Config19888(subnet, low, high string) *config.DHCPServerConfig {
	return &config.DHCPServerConfig{
		DHCPLocalServer: &config.DHCPLocalServerConfig{
			Groups: map[string]*config.DHCPServerGroup{
				"lan": {
					Name:       "lan",
					Interfaces: []string{"eth1"},
					Pools: []*config.DHCPPool{
						{
							Name:      "p1",
							Subnet:    subnet,
							RangeLow:  low,
							RangeHigh: high,
						},
					},
				},
			},
		},
	}
}

func TestRollbackAfterAmbiguousRestartFailureForcesRestart19888(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")

	var (
		mu              sync.Mutex
		active          = false
		servingBytes    string
		failNextRestart bool
		failResetFailed bool
		calls           []string
	)
	mgr := NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			mu.Lock()
			defer mu.Unlock()
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if len(args) >= 2 && args[0] == "restart" && args[1] == kea4Svc {
				// Simulate systemd actually loading the newly rendered file on disk
				// before returning an ambiguous command timeout/error.
				raw, err := os.ReadFile(conf4)
				if err != nil {
					return err
				}
				servingBytes = string(raw)
				active = true
				if failNextRestart {
					return errors.New("systemctl restart timeout after reload")
				}
				return nil
			}
			if len(args) >= 2 && args[0] == "reset-failed" && args[1] == kea4Svc && failResetFailed {
				return errors.New("systemctl reset-failed failed")
			}
			return nil
		},
		func(unit string) bool {
			mu.Lock()
			defer mu.Unlock()
			return unit == kea4Svc && active
		},
	)

	cfgA := testDHCPv4Config19888("10.10.1.0/24", "10.10.1.10", "10.10.1.50")
	cfgB := testDHCPv4Config19888("10.10.2.0/24", "10.10.2.10", "10.10.2.50")

	// 1. Apply A cleanly -> loaded and cached.
	if err := mgr.Apply(cfgA); err != nil {
		t.Fatalf("Apply(A): %v", err)
	}
	bytesA, err := os.ReadFile(conf4)
	if err != nil {
		t.Fatalf("read conf4 A: %v", err)
	}

	// Control: re-applying proven unchanged A on healthy active unit skips restart.
	mu.Lock()
	calls = nil
	mu.Unlock()
	if err := mgr.Apply(cfgA); err != nil {
		t.Fatalf("Apply(A) unchanged control: %v", err)
	}
	mu.Lock()
	unchangedCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(unchangedCalls) != 0 {
		t.Fatalf("unchanged A-to-A apply caused unexpected systemctl calls: %v", unchangedCalls)
	}

	// 2. Apply B: restart loads B into Kea, then returns an ambiguous error,
	// and reset-failed also fails.
	mu.Lock()
	failNextRestart = true
	failResetFailed = true
	calls = nil
	mu.Unlock()
	if err := mgr.Apply(cfgB); err == nil {
		t.Fatal("Apply(B): expected ambiguous restart error, got nil")
	}
	mu.Lock()
	if !strings.Contains(servingBytes, "10.10.2.0/24") {
		t.Fatalf("expected simulated Kea to be serving B, got: %s", servingBytes)
	}
	// 3. Roll back to A while Kea is healthy/active serving B.
	failNextRestart = false
	failResetFailed = false
	calls = nil
	mu.Unlock()

	if err := mgr.Apply(cfgA); err != nil {
		t.Fatalf("rollback Apply(A): %v", err)
	}
	mu.Lock()
	rollbackCalls := append([]string(nil), calls...)
	finalServing := servingBytes
	mu.Unlock()

	restarted := false
	for _, c := range rollbackCalls {
		if c == "restart "+kea4Svc {
			restarted = true
			break
		}
	}
	if !restarted {
		t.Fatalf("#19888: rollback Apply(A) skipped restart after ambiguous B failure; calls=%v", rollbackCalls)
	}
	if finalServing != string(bytesA) {
		t.Fatalf("#19888: Kea still serving stale bytes after rollback to A")
	}

	// Control after rollback confirmed: another A-to-A apply skips restart again.
	mu.Lock()
	calls = nil
	mu.Unlock()
	if err := mgr.Apply(cfgA); err != nil {
		t.Fatalf("post-rollback Apply(A): %v", err)
	}
	mu.Lock()
	postCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(postCalls) != 0 {
		t.Fatalf("post-rollback unchanged A apply caused unexpected systemctl calls: %v", postCalls)
	}
}

func TestShutdownOvertakenByNewerApplyStopOutcome19889(t *testing.T) {
	t.Run("OvertakingFailedStopMakesShutdownFail", func(t *testing.T) {
		dir := t.TempDir()
		conf4 := filepath.Join(dir, "kea-dhcp4.conf")
		conf6 := filepath.Join(dir, "kea-dhcp6.conf")

		stopErr := errors.New("systemctl stop kea-dhcp4-server failed")
		var (
			mu       sync.Mutex
			active4  = true
			stopHits int
		)
		mgr := NewManagerForTesting(
			conf4, conf6,
			func(args ...string) error {
				mu.Lock()
				defer mu.Unlock()
				if len(args) >= 2 && args[0] == "stop" && args[1] == kea4Svc {
					stopHits++
					return stopErr
				}
				return nil
			},
			func(unit string) bool {
				mu.Lock()
				defer mu.Unlock()
				return unit == kea4Svc && active4
			},
		)

		barrierReached := make(chan struct{})
		releaseShutdown := make(chan struct{})
		mgr.afterShutdownGenForTest = func(uint64) {
			close(barrierReached)
			<-releaseShutdown
		}

		shutdownErrCh := make(chan error, 1)
		go func() {
			shutdownErrCh <- mgr.Shutdown()
		}()

		<-barrierReached
		// Overtaking apply allocates a newer generation G+1, enters apply under
		// the shuttingDown latch, gets coerced to stop, and fails its stop.
		cfg := testDHCPv4Config19888("10.10.1.0/24", "10.10.1.10", "10.10.1.50")
		if err := mgr.Apply(cfg); !errors.Is(err, stopErr) {
			t.Fatalf("overtaking Apply err = %v, want %v", err, stopErr)
		}
		close(releaseShutdown)

		err := <-shutdownErrCh
		if err == nil {
			t.Fatal("#19889: Shutdown returned nil after overtaking stop failed while Kea remained active")
		}
		if !errors.Is(err, stopErr) {
			t.Fatalf("#19889: Shutdown err = %v, want wrapped %v", err, stopErr)
		}
		mu.Lock()
		hits := stopHits
		mu.Unlock()
		if hits == 0 {
			t.Fatal("expected at least one stop attempt")
		}
	})

	t.Run("OvertakingSuccessfulStopSatisfiesShutdown", func(t *testing.T) {
		dir := t.TempDir()
		conf4 := filepath.Join(dir, "kea-dhcp4.conf")
		conf6 := filepath.Join(dir, "kea-dhcp6.conf")

		var (
			mu       sync.Mutex
			active4  = true
			stopHits int
		)
		mgr := NewManagerForTesting(
			conf4, conf6,
			func(args ...string) error {
				mu.Lock()
				defer mu.Unlock()
				if len(args) >= 2 && args[0] == "stop" && args[1] == kea4Svc {
					stopHits++
					active4 = false
				}
				return nil
			},
			func(unit string) bool {
				mu.Lock()
				defer mu.Unlock()
				return unit == kea4Svc && active4
			},
		)

		barrierReached := make(chan struct{})
		releaseShutdown := make(chan struct{})
		mgr.afterShutdownGenForTest = func(uint64) {
			close(barrierReached)
			<-releaseShutdown
		}

		shutdownErrCh := make(chan error, 1)
		go func() {
			shutdownErrCh <- mgr.Shutdown()
		}()

		<-barrierReached
		cfg := testDHCPv4Config19888("10.10.1.0/24", "10.10.1.10", "10.10.1.50")
		if err := mgr.Apply(cfg); err != nil {
			t.Fatalf("overtaking coerced Apply err = %v, want nil", err)
		}
		close(releaseShutdown)

		if err := <-shutdownErrCh; err != nil {
			t.Fatalf("Shutdown err = %v, want nil after overtaking stop cleanly stopped Kea", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if active4 {
			t.Fatal("expected kea4 to be stopped")
		}
		if stopHits != 1 {
			t.Fatalf("stopHits = %d, want 1 (successful overtaking stop satisfies Shutdown)", stopHits)
		}
	})
}
