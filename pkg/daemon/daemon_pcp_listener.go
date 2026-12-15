package daemon

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

const (
	pcpListenerRetryBaseDelay = 200 * time.Millisecond
	pcpListenerRetryMaxDelay  = 5 * time.Second
)

// pcpListenerState owns optional listener binding seams and bounded rebind
// retry state for unresolved or transiently failing PCP UDP bindings (#19871).
type pcpListenerState struct {
	listenFn      func(pcp.ListenBinding) (*net.UDPConn, error)
	retryInterval time.Duration

	mu      sync.Mutex
	cfg     *config.Config
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
}

func (b *daemonPCPBackend) listenerState() *pcpListenerState {
	if b.listener == nil {
		b.listener = &pcpListenerState{}
	}
	return b.listener
}

func (b *daemonPCPBackend) listenerListenFn() func(pcp.ListenBinding) (*net.UDPConn, error) {
	if b == nil || b.listener == nil {
		return nil
	}
	return b.listener.listenFn
}

func (b *daemonPCPBackend) listenerRetryRunning() bool {
	if b == nil || b.listener == nil {
		return false
	}
	s := b.listener
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

func (b *daemonPCPBackend) listenerDesiredConfig() *config.Config {
	if b == nil || b.listener == nil {
		return nil
	}
	s := b.listener
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// stopListenerRetryAsync cancels any active listener rebind retry loop without
// waiting while the caller holds d.pcpMu; caller MUST wait on the returned
// channel after releasing d.pcpMu.
func (b *daemonPCPBackend) stopListenerRetryAsync() chan struct{} {
	if b == nil || b.listener == nil {
		return nil
	}
	s := b.listener
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	s.cancel = nil
	s.done = nil
	s.running = false
	s.cfg = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return done
}

// ensureListenerRetry stores the latest desired config and ensures a bounded
// background rebind retry worker is running until retryFn returns true (#19871).
func (b *daemonPCPBackend) ensureListenerRetry(
	cfg *config.Config,
	retryFn func(ctx context.Context) bool,
) {
	s := b.listenerState()
	s.mu.Lock()
	s.cfg = cfg
	if s.running {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	baseDelay := s.retryInterval
	if baseDelay <= 0 {
		baseDelay = pcpListenerRetryBaseDelay
	}
	s.cancel = cancel
	s.done = done
	s.running = true
	s.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		delay := baseDelay
		maxDelay := pcpListenerRetryMaxDelay
		if baseDelay > maxDelay {
			maxDelay = baseDelay
		}
		for {
			timer := time.NewTimer(delay)
			select {
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if retryFn(runCtx) {
				s.mu.Lock()
				if s.done == done {
					s.cancel = nil
					s.done = nil
					s.running = false
				}
				s.mu.Unlock()
				return
			}
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		}
	}()
}

// reconcilePCPListenerRetry runs one rebind attempt for unresolved/failed
// desired bindings under d.pcpMu. Returns true when converged or stopped.
func (d *Daemon) reconcilePCPListenerRetry(runCtx context.Context) bool {
	d.pcpMu.Lock()
	defer d.pcpMu.Unlock()
	if runCtx.Err() != nil || d.pcpShuttingDown.Load() || d.pcpSrv == nil || d.pcpBackend == nil {
		return true
	}
	cfg := d.pcpBackend.listenerDesiredConfig()
	if cfg == nil || cfg.Security.NAT.PCP == nil || !cfg.Security.NAT.PCP.Enabled {
		return true
	}
	resolved := buildPCPServerConfig(cfg.Security.NAT.PCP)
	bindings, insideMeta, bindKey, hasUnresolved := buildDaemonPCPBindingsDetailed(cfg, resolved, d.pcpIfIndexFn)
	d.pcpBackend.updateConfig(cfg, insideMeta)
	if len(bindings) == 0 {
		if d.pcpLn != nil {
			_ = d.pcpLn.Close()
			d.pcpLn = nil
			d.pcpBindingsKey = ""
		}
		return !hasUnresolved
	}
	ln := d.pcpLn
	createdNew := false
	if ln == nil {
		var err error
		ln, err = pcp.NewReconcilingListener(d.pcpSrv, d.pcpBackend.listenerListenFn())
		if err != nil {
			slog.Warn("pcp: failed to create reconciling UDP listener", "err", err)
			return false
		}
		ln.Start(context.Background())
		createdNew = true
	}
	failed, err := ln.Reconcile(bindings)
	if err != nil {
		slog.Debug("pcp: listener rebind retry still has failed bindings", "failed", len(failed), "err", err)
	}
	if len(ln.ActiveBindings()) == 0 {
		_ = ln.Close()
		if !createdNew {
			d.pcpLn = nil
		}
	} else if createdNew {
		d.pcpLn = ln
	}
	if len(failed) == 0 && !hasUnresolved {
		d.pcpBindingsKey = bindKey
		return true
	}
	d.pcpBindingsKey = ""
	return false
}
