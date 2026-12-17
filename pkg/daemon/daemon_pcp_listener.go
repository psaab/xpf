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
	listenFn       func(pcp.ListenBinding) (*net.UDPConn, error)
	announceSendFn func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error
	retryInterval  time.Duration

	mu               sync.Mutex
	cfg              *config.Config
	rev              uint64
	cancel           context.CancelFunc
	done             chan struct{}
	running          bool
	warnedUnresolved map[string]struct{}
	lastMetaCfg      *config.Config
	lastInsideMeta   map[uint16]pcpInsideMeta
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

func (b *daemonPCPBackend) listenerAnnounceSendFn() func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error {
	if b == nil || b.listener == nil {
		return nil
	}
	return b.listener.announceSendFn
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
	s.rev++
	s.cfg = nil
	s.lastMetaCfg = nil
	s.lastInsideMeta = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return done
}

// reportUnresolvedBindings emits at most one slog.Warn per unresolved binding
// key (demoting repeats during background retries to Debug) and logs an Info
// recovery signal when a previously unresolved binding resolves (#20513).
func (b *daemonPCPBackend) reportUnresolvedBindings(unresolved []pcpUnresolvedBinding) {
	if b == nil {
		return
	}
	s := b.listenerState()
	cur := make(map[string]pcpUnresolvedBinding, len(unresolved))
	for _, u := range unresolved {
		cur[u.key] = u
	}
	var toWarn []pcpUnresolvedBinding
	var toDebug []pcpUnresolvedBinding
	var resolved []string
	s.mu.Lock()
	if s.warnedUnresolved == nil {
		s.warnedUnresolved = make(map[string]struct{})
	}
	for _, u := range unresolved {
		if _, already := s.warnedUnresolved[u.key]; already {
			toDebug = append(toDebug, u)
		} else {
			s.warnedUnresolved[u.key] = struct{}{}
			toWarn = append(toWarn, u)
		}
	}
	for prev := range s.warnedUnresolved {
		if _, still := cur[prev]; !still {
			delete(s.warnedUnresolved, prev)
			resolved = append(resolved, prev)
		}
	}
	s.mu.Unlock()
	for _, u := range toWarn {
		slog.Warn(u.msg, u.args...)
	}
	for _, u := range toDebug {
		slog.Debug(u.msg, u.args...)
	}
	for _, k := range resolved {
		slog.Info("pcp: previously unresolved listen binding resolved", "binding", k)
	}
}

func (b *daemonPCPBackend) recordListenerInsideMeta(cfg *config.Config, insideMeta map[uint16]pcpInsideMeta) {
	if b == nil {
		return
	}
	s := b.listenerState()
	s.mu.Lock()
	s.lastMetaCfg = cfg
	s.lastInsideMeta = insideMeta
	s.mu.Unlock()
}

func (b *daemonPCPBackend) listenerInsideMetaChanged(cfg *config.Config, insideMeta map[uint16]pcpInsideMeta) bool {
	if b == nil {
		return true
	}
	s := b.listenerState()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastMetaCfg != cfg || !pcpInsideMetaEqual(s.lastInsideMeta, insideMeta)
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
	s.rev++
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
			s.mu.Lock()
			attemptRev := s.rev
			s.mu.Unlock()
			if retryFn(runCtx) {
				s.mu.Lock()
				if s.done != done {
					s.mu.Unlock()
					return
				}
				// #20665: retire only when no newer ensureListenerRetry updated
				// desired work while retryFn was running (e.g. during post-unlock
				// startup announcement).
				if s.rev == attemptRev {
					s.cancel = nil
					s.done = nil
					s.running = false
					s.mu.Unlock()
					return
				}
				s.mu.Unlock()
				delay = baseDelay
				continue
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
	var startupAnnounceLn *pcp.Listener
	defer func() {
		if startupAnnounceLn != nil {
			d.emitPCPStateLossAnnounceOn(startupAnnounceLn, "startup", time.Now())
		}
	}()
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
	bindings, insideMeta, bindKey, unresolved := buildDaemonPCPBindingsDetailed(cfg, resolved, d.pcpIfIndexFn)
	d.pcpBackend.reportUnresolvedBindings(unresolved)
	retryableUnresolved := hasRetryablePCPUnresolved(unresolved)
	if d.pcpBackend.listenerInsideMetaChanged(cfg, insideMeta) {
		d.pcpBackend.updateConfig(cfg, insideMeta)
		d.pcpBackend.recordListenerInsideMeta(cfg, insideMeta)
	}
	if len(bindings) == 0 {
		if d.pcpLn != nil {
			_ = d.pcpLn.Close()
			d.pcpLn = nil
			d.pcpBindingsKey = ""
		}
		d.pcpBackend.activeListener.Store(nil)
		d.pcpDesiredBindings = len(unresolved)
		d.pcpFailedBindings = 0
		d.pcpUnresolvedBindings = len(unresolved)
		return !retryableUnresolved
	}
	ln := d.pcpLn
	createdNew := false
	if ln == nil {
		var err error
		ln, err = pcp.NewReconcilingListener(d.pcpSrv, d.pcpBackend.listenerListenFn())
		if err != nil {
			d.pcpDesiredBindings = len(bindings) + len(unresolved)
			d.pcpFailedBindings = len(bindings)
			d.pcpUnresolvedBindings = len(unresolved)
			slog.Warn("pcp: failed to create reconciling UDP listener", "err", err)
			return false
		}
		if fn := d.pcpBackend.listenerAnnounceSendFn(); fn != nil {
			ln.SetAnnounceSendFn(fn)
		}
		ln.Start(context.Background())
		createdNew = true
	}
	failed, err := ln.Reconcile(bindings)
	d.pcpDesiredBindings = len(bindings) + len(unresolved)
	d.pcpFailedBindings = len(failed)
	d.pcpUnresolvedBindings = len(unresolved)
	if err != nil {
		slog.Debug("pcp: listener rebind retry still has failed bindings", "failed", len(failed), "err", err)
	}
	if len(ln.ActiveBindings()) == 0 {
		_ = ln.Close()
		if !createdNew {
			d.pcpLn = nil
		}
		d.pcpBackend.activeListener.Store(nil)
	} else {
		if createdNew {
			d.pcpLn = ln
		}
		d.pcpBackend.activeListener.Store(d.pcpLn)
		if !d.pcpStartupAnnounced && !d.pcpLeaseSyncIsPureStandby() {
			d.pcpStartupAnnounced = true
			startupAnnounceLn = d.pcpLn
		}
	}
	if len(failed) == 0 && !retryableUnresolved {
		d.pcpBindingsKey = bindKey
		return true
	}
	d.pcpBindingsKey = ""
	return false
}
