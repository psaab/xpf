package daemon

import (
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/routing"
)

// Backoff bounds for re-driving learned-route refresh after a transient zebra
// RIB provenance error (#19081): 2s -> 4s -> 8s -> 16s -> 32s -> 60s (cap).
// Vars so unit tests can exercise backoff and recovery in milliseconds.
var (
	clusterNull0RetryInitial19081 = 2 * time.Second
	clusterNull0RetryMax19081     = 60 * time.Second
)

type clusterNull0RetryState19081 struct {
	mu         sync.Mutex
	stopped    bool
	timer      *time.Timer
	nextDelay  time.Duration
	lastFailAt time.Time
	failedFams map[int]bool
	unregister func()
	// retryMarkFn overrides the route-listener mark in unit tests.
	retryMarkFn func()
}

// installClusterNull0Verifier19081 wires fibimport's #19081 provenance check
// to this daemon's active cluster state and FRR manager using a token-scoped
// registration so overlapping Daemon lifetimes cannot clobber each other.
func (d *Daemon) installClusterNull0Verifier19081() {
	if d == nil {
		return
	}
	unreg := routing.RegisterClusterNull0Verifier(d.verifyClusterNull0Default19081)
	d.clusterNull0Retry.mu.Lock()
	prev := d.clusterNull0Retry.unregister
	d.clusterNull0Retry.stopped = false
	d.clusterNull0Retry.unregister = unreg
	d.clusterNull0Retry.mu.Unlock()
	if prev != nil {
		prev()
	}
}

// clearClusterNull0Verifier19081 cancels any armed provenance retry timer and
// unregisters this daemon's verifier (if still active). Idempotent and safe
// from both runShutdownSequence and Run's deferred early-error cleanup (#19081).
func (d *Daemon) clearClusterNull0Verifier19081() {
	if d == nil {
		return
	}
	d.clusterNull0Retry.mu.Lock()
	d.clusterNull0Retry.stopped = true
	if d.clusterNull0Retry.timer != nil {
		d.clusterNull0Retry.timer.Stop()
		d.clusterNull0Retry.timer = nil
	}
	d.clusterNull0Retry.nextDelay = 0
	d.clusterNull0Retry.lastFailAt = time.Time{}
	d.clusterNull0Retry.failedFams = nil
	unreg := d.clusterNull0Retry.unregister
	d.clusterNull0Retry.unregister = nil
	d.clusterNull0Retry.mu.Unlock()
	if unreg != nil {
		unreg()
	}
}

// verifyClusterNull0Default19081 confirms whether a main-table kernel default
// static blackhole/unreachable at priority 20 is genuinely FRR's internal
// tag-2500 cluster Null0 default (#19081).
//
// Standalone nodes (cfg.Chassis.Cluster == nil) short-circuit to (false, nil)
// with zero vtysh invocations. Cluster nodes query zebra's default-VRF RIB for
// the tag-2500 cluster Null0 default; transient query failures arm a bounded,
// backed-off route-listener retry so a standby/split-RG node never stays
// stranded at ClusterTerminal=false once zebra recovers.
func (d *Daemon) verifyClusterNull0Default19081(family int) (bool, error) {
	if d == nil || d.frr == nil || d.store == nil {
		return false, nil
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil || cfg.Chassis.Cluster == nil {
		d.noteClusterNull0VerifySuccess19081(family)
		return false, nil
	}
	ok, err := d.frr.ClusterNull0DefaultInstalledForLifetime19081(family)
	if err != nil {
		d.noteClusterNull0VerifyError19081(family)
		return false, err
	}
	d.noteClusterNull0VerifySuccess19081(family)
	return ok, nil
}

func (d *Daemon) noteClusterNull0VerifyError19081(family int) {
	s := &d.clusterNull0Retry
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	now := time.Now()
	if !s.lastFailAt.IsZero() && now.Sub(s.lastFailAt) > 2*clusterNull0RetryMax19081 {
		s.nextDelay = 0
	}
	s.lastFailAt = now
	if s.failedFams == nil {
		s.failedFams = make(map[int]bool, 2)
	}
	s.failedFams[family] = true
	if s.timer != nil {
		return
	}
	delay := s.nextDelay
	if delay <= 0 {
		delay = clusterNull0RetryInitial19081
	}
	next := delay * 2
	if next > clusterNull0RetryMax19081 {
		next = clusterNull0RetryMax19081
	}
	s.nextDelay = next
	s.timer = time.AfterFunc(delay, d.fireClusterNull0Retry19081)
}

func (d *Daemon) noteClusterNull0VerifySuccess19081(family int) {
	s := &d.clusterNull0Retry
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failedFams) == 0 {
		return
	}
	delete(s.failedFams, family)
	if len(s.failedFams) == 0 {
		s.nextDelay = 0
		s.lastFailAt = time.Time{}
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
	}
}

func (d *Daemon) fireClusterNull0Retry19081() {
	s := &d.clusterNull0Retry
	s.mu.Lock()
	if s.stopped {
		s.timer = nil
		s.mu.Unlock()
		return
	}
	s.timer = nil
	markFn := s.retryMarkFn
	s.mu.Unlock()
	if markFn != nil {
		markFn()
		return
	}
	d.markRouteListenerForClusterNull0Retry19081()
}

// markRouteListenerForClusterNull0Retry19081 asks the learned-route coalescer
// to re-run actuateLearnedRouteRefresh (without dirtying next-table carve-outs)
// so a recovered zebra RIB upgrades ClusterTerminal=false -> true (#19081).
func (d *Daemon) markRouteListenerForClusterNull0Retry19081() {
	if loop := d.routeListenerLoop.Load(); loop != nil {
		loop.Mark()
		return
	}
	d.routeListenerPending.Store(true)
	if loop := d.routeListenerLoop.Load(); loop != nil && d.routeListenerPending.Swap(false) {
		loop.Mark()
	}
}
