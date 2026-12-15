package frr

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type retryConvergeExec19918 struct {
	mu          sync.Mutex
	reloadErr   error
	testErr     error
	testHook    func(ctx context.Context) error
	overlayErr  error
	reloadCalls int
	testCalls   int
	vtyshCalls  int
}

func (e *retryConvergeExec19918) Vtysh(context.Context, string) (string, error) {
	return "", nil
}

func (e *retryConvergeExec19918) FrrReloadPy(context.Context, string) error {
	e.mu.Lock()
	e.reloadCalls++
	err := e.reloadErr
	e.mu.Unlock()
	return err
}

func (e *retryConvergeExec19918) FrrReloadPyTest(ctx context.Context, _ string) error {
	e.mu.Lock()
	e.testCalls++
	hook := e.testHook
	err := e.testErr
	e.mu.Unlock()
	if hook != nil {
		return hook(ctx)
	}
	return err
}

func (e *retryConvergeExec19918) VtyshLoad(context.Context, string) ([]byte, error) {
	e.mu.Lock()
	e.vtyshCalls++
	e.mu.Unlock()
	return nil, nil
}

func (e *retryConvergeExec19918) VtyshLoadDaemon(context.Context, string, string) ([]byte, error) {
	e.mu.Lock()
	err := e.overlayErr
	e.mu.Unlock()
	return nil, err
}

func (e *retryConvergeExec19918) VtyshDaemon(context.Context, string, string) ([]byte, error) {
	e.mu.Lock()
	err := e.overlayErr
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return []byte("route-map xpf-qnh-test, permit, sequence 10\n  Set clauses:\n    metric 100\n"), nil
}

func (e *retryConvergeExec19918) VtyshStream(context.Context, string) (io.ReadCloser, func() error, error) {
	return io.NopCloser(strings.NewReader("")), func() error { return nil }, nil
}

// TestDegradedRetryUsesSharedReloadVerification19918 pins #19918:
// retryReloadOnce shares the cancellation-aware primary reload classifier with
// foreground reloadLocked so nonzero reload + verified-empty --test + restored
// overlays ends the degraded episode, whereas residual diff, verifier error,
// overlay failure, cancellation, or missing frr-reload.py keep retry armed.
func TestDegradedRetryUsesSharedReloadVerification19918(t *testing.T) {
	seedDegraded := func(t *testing.T, exec *retryConvergeExec19918, withOverlay bool) *Manager {
		t.Helper()
		conf := filepath.Join(t.TempDir(), "frr.conf")
		m := NewForTest(conf, exec)
		m.DisableDegradedRetry()
		exec.reloadErr = errors.New("frr-reload.py: initial failure")
		exec.testErr = errors.New("diff remains")
		var overlays map[string]string
		if withOverlay {
			overlays = map[string]string{"ospfd": "route-map xpf-qnh-test permit 10\n set metric 100\n"}
		}
		err := m.commitManagedSection("ip route 10.0.0.0/8 192.0.2.1\n", overlays)
		if !errors.Is(err, ErrFRRReloadDegraded) {
			t.Fatalf("initial commit err = %v, want ErrFRRReloadDegraded", err)
		}
		if !m.ReloadDegraded() {
			t.Fatal("premise: manager must start degraded")
		}
		return m
	}

	t.Run("nonzero retry plus empty --test diff and restored overlays converges", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, true)
		exec.reloadErr = errors.New("frr-reload.py: benign dependent removal rejection")
		exec.testErr = nil

		stop, notFound := m.retryReloadOnce(context.Background())
		if !stop || notFound {
			t.Fatalf("retryReloadOnce = (stop=%v, notFound=%v), want (true, false)", stop, notFound)
		}
		if m.ReloadDegraded() {
			t.Fatal("ReloadDegraded must clear after verified-empty convergence")
		}
	})

	t.Run("residual diff keeps degraded retry active", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, false)
		exec.reloadErr = errors.New("frr-reload.py: rejected line")
		exec.testErr = errors.New("frr-reload.py --test: diff remains")

		stop, notFound := m.retryReloadOnce(context.Background())
		if stop || notFound {
			t.Fatalf("retryReloadOnce = (stop=%v, notFound=%v), want (false, false)", stop, notFound)
		}
		if !m.ReloadDegraded() {
			t.Fatal("ReloadDegraded must remain true when diff remains")
		}
	})

	t.Run("verifier error keeps degraded retry active", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, false)
		exec.reloadErr = errors.New("frr-reload.py: rejected line")
		exec.testErr = errors.New("exec timeout")

		stop, notFound := m.retryReloadOnce(context.Background())
		if stop || notFound {
			t.Fatalf("retryReloadOnce = (stop=%v, notFound=%v), want (false, false)", stop, notFound)
		}
		if !m.ReloadDegraded() {
			t.Fatal("ReloadDegraded must remain true on verifier error")
		}
	})

	t.Run("overlay reconcile failure prevents convergence even on empty --test diff", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, true)
		exec.reloadErr = errors.New("frr-reload.py: benign error")
		exec.testErr = nil
		exec.overlayErr = errors.New("ospfd vtysh failed")

		stop, notFound := m.retryReloadOnce(context.Background())
		if stop || notFound {
			t.Fatalf("retryReloadOnce = (stop=%v, notFound=%v), want (false, false)", stop, notFound)
		}
		if !m.ReloadDegraded() {
			t.Fatal("ReloadDegraded must stay true when overlay recovery fails")
		}
	})

	t.Run("cancellation interrupts verifier and does not certify convergence", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, false)
		ctx, cancel := context.WithCancel(context.Background())
		exec.reloadErr = errors.New("frr-reload.py: failed")
		sawCancelled := false
		exec.testHook = func(tctx context.Context) error {
			cancel()
			<-tctx.Done()
			sawCancelled = true
			return tctx.Err()
		}

		stop, _ := m.retryReloadOnce(ctx)
		if !sawCancelled {
			t.Fatal("verifier context must observe caller cancellation")
		}
		if !stop {
			t.Fatal("cancelled retryReloadOnce must stop episode")
		}
		if !m.ReloadDegraded() {
			t.Fatal("cancelled retry must NOT clear ReloadDegraded")
		}
	})

	t.Run("missing frr-reload.py skips verifier and preserves slow-cadence classification", func(t *testing.T) {
		exec := &retryConvergeExec19918{}
		m := seedDegraded(t, exec, false)
		beforeTests := exec.testCalls
		exec.reloadErr = os.ErrNotExist
		exec.testErr = nil

		stop, notFound := m.retryReloadOnce(context.Background())
		if stop || !notFound {
			t.Fatalf("missing tool retryReloadOnce = (stop=%v, notFound=%v), want (false, true)", stop, notFound)
		}
		if exec.testCalls != beforeTests {
			t.Fatalf("missing tool must skip --test verifier: before=%d after=%d", beforeTests, exec.testCalls)
		}
		if !m.ReloadDegraded() {
			t.Fatal("missing tool must keep ReloadDegraded true")
		}
	})
}
