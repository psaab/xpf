package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/ipsec"
)

// TestBootstrapRollbackClearsAbandonedIPsecAndRecoversOnNextCommit20182 pins
// that entering bootstrap mode on a timed-out first `commit confirmed` removes
// the abandoned swanctl snippet and unloads strongSwan connections/secrets,
// reports Clear failures as a degraded bootstrap step, and allows a subsequent
// corrected commit to reapply IPsec cleanly in the same process.
func TestBootstrapRollbackClearsAbandonedIPsecAndRecoversOnNextCommit20182(t *testing.T) {
	t.Run("clean clear and recovery", func(t *testing.T) {
		dir := t.TempDir()
		mgr := ipsec.NewWithConfigDir(dir)

		var scMu sync.Mutex
		var scCalls [][]string
		mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
			scMu.Lock()
			scCalls = append(scCalls, append([]string(nil), args...))
			scMu.Unlock()
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := &Daemon{
			daemonCtx: ctx,
			ipsec:     mgr,
		}

		cfg := multiAddrDaemonConfig("198.51.100.1,198.51.100.2")
		if err := d.applyIPsecTracked(cfg); err != nil {
			t.Fatalf("initial applyIPsecTracked: %v", err)
		}
		confPath := filepath.Join(dir, ipsec.BPFRXConfFile)
		if _, err := os.Stat(confPath); err != nil {
			t.Fatalf("premise: expected %s after initial apply: %v", confPath, err)
		}
		scMu.Lock()
		scCalls = nil
		scMu.Unlock()

		steps := d.withdrawAbandonedServicesForBootstrap()
		for _, st := range steps {
			if st.err != nil {
				t.Fatalf("unexpected bootstrap teardown failure on %s: %v", st.name, st.err)
			}
		}

		// Abandoned swanctl snippet and PSK must be gone from disk.
		if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("abandoned swanctl snippet %s survived bootstrap rollback (err=%v)", confPath, err)
		}
		if d.ipsecLastAppliedCfg != nil || d.ipsecLoadedCfg.Load() != nil {
			t.Fatal("daemon retained abandoned IPsec config pointers after bootstrap rollback")
		}
		// swanctl --load-all must have run after deleting xpf.conf to unload connections/secrets.
		scMu.Lock()
		sawReload := false
		for _, args := range scCalls {
			if strings.Contains(strings.Join(args, " "), "--load-all") {
				sawReload = true
				break
			}
		}
		scMu.Unlock()
		if !sawReload {
			t.Fatalf("expected swanctl --load-all during bootstrap rollback Clear, calls=%v", scCalls)
		}

		// A later corrected commit must reapply IPsec cleanly in the same process.
		if err := d.applyIPsecTracked(cfg); err != nil {
			t.Fatalf("reapply after bootstrap rollback failed: %v", err)
		}
		if _, err := os.Stat(confPath); err != nil {
			t.Fatalf("expected %s after post-rollback reapply: %v", confPath, err)
		}
	})

	t.Run("clear failure surfaces as degraded step", func(t *testing.T) {
		dir := t.TempDir()
		mgr := ipsec.NewWithConfigDir(dir)
		failClear := false
		mgr.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
			if failClear {
				return []byte("vici socket down"), errors.New("exit status 1")
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := &Daemon{
			daemonCtx: ctx,
			ipsec:     mgr,
		}
		if err := d.applyIPsecTracked(multiAddrDaemonConfig("198.51.100.1,198.51.100.2")); err != nil {
			t.Fatalf("initial applyIPsecTracked: %v", err)
		}

		failClear = true
		steps := d.withdrawAbandonedServicesForBootstrap()
		foundIPsecErr := false
		for _, st := range steps {
			if st.name == "clear IPsec connections" && st.err != nil {
				foundIPsecErr = true
			}
		}
		if !foundIPsecErr {
			t.Fatalf("expected degraded bootstrap step for failed IPsec Clear, got steps=%+v", steps)
		}
	})
}
