package ipsec

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

const (
	// DefaultPeerFailoverInterval is the default poll cadence for monitoring
	// multi-address IKE gateway initiator health (#19368).
	DefaultPeerFailoverInterval = 5 * time.Second
	// DefaultPeerFailoverTimeout is the default dwell time an active
	// multi-address gateway may remain unestablished while dialing (or absent
	// for establish-tunnels immediately) before rotating to its next backup
	// peer (#19368). At strongSwan's default IKE_SA_INIT retransmission
	// schedule (0s, +4s, +11.2s), 15s covers three unanswered exchanges.
	DefaultPeerFailoverTimeout = 15 * time.Second
	// DefaultPeerFailoverMaxBackoff caps exponential rotation backoff when
	// every configured peer on a multi-address gateway is unreachable (#19368).
	DefaultPeerFailoverMaxBackoff = 120 * time.Second
	// DefaultPeerFailoverInitiateBudget caps how long ApplyPeerFailoverDecisions
	// may spend launching post-rotation child initiations in one tick (#20324)
	// so a correlated multi-gateway WAN outage cannot serialize G*C*5s waits
	// while the daemon holds ipsecApplyMu.
	DefaultPeerFailoverInitiateBudget = 5 * time.Second
	// defaultPeerFailoverInitiateConcurrency bounds parallel swanctl --initiate
	// workers inside one failover tick (#20324).
	defaultPeerFailoverInitiateConcurrency = 16
)

// PeerFailoverConfig tunes multi-address IKE gateway initiator failover
// timing (#19368, #20324). Zero fields use the package defaults.
type PeerFailoverConfig struct {
	Timeout             time.Duration
	MaxBackoff          time.Duration
	InitiateBudget      time.Duration
	InitiateConcurrency int
	Now                 func() time.Time
}

// MultiAddrTarget describes one active, initiator-capable multi-address
// swanctl connection eligible for backup-peer failover (#19368).
type MultiAddrTarget struct {
	ConnName          string
	LocalAddr         string
	Addrs             []string
	HasImmediate      bool
	ChildNames        []string
	ImmediateChildren []string
}

// PeerFailoverDecision records one multi-address connection whose initiator
// dial target should rotate from FromPeer to ToPeer (#19368).
type PeerFailoverDecision struct {
	ConnName         string
	FromPeer         string
	ToPeer           string
	HasImmediate     bool
	InitiateChildren []string
}

type peerFailoverEntry struct {
	targetIdentity        string
	unhealthySince        time.Time
	sawConnecting         bool
	sawDialFailure        bool
	lastFailoverAt        time.Time
	consecutiveFails      int
	childNames            []string
	lastInitOutReq        uint64
	hasInitOutReqBaseline bool
}

type failoverInitTask struct {
	connName    string
	child       string
	isImmediate bool
}

type peerFailoverTracker struct {
	mu                  sync.Mutex
	timeout             time.Duration
	maxBackoff          time.Duration
	initiateBudget      time.Duration
	initiateConcurrency int
	now                 func() time.Time
	entries             map[string]*peerFailoverEntry
	deferredInits       map[string]failoverInitTask
	deferredByConn      map[string]map[string]struct{}
	deferredVisits      int // test-observable visit counter for O(G+D) scaling (#20792)
}

// ConfigurePeerFailover sets timing and clock overrides for multi-address
// gateway initiator failover on m (#19368, #20324). Zero fields keep package
// defaults.
func (m *Manager) ConfigurePeerFailover(cfg PeerFailoverConfig) {
	t := m.failoverTracker()
	t.mu.Lock()
	defer t.mu.Unlock()
	if cfg.Timeout > 0 {
		t.timeout = cfg.Timeout
	} else {
		t.timeout = DefaultPeerFailoverTimeout
	}
	if cfg.MaxBackoff > 0 {
		t.maxBackoff = cfg.MaxBackoff
	} else {
		t.maxBackoff = DefaultPeerFailoverMaxBackoff
	}
	if cfg.InitiateBudget > 0 {
		t.initiateBudget = cfg.InitiateBudget
	} else {
		t.initiateBudget = DefaultPeerFailoverInitiateBudget
	}
	if cfg.InitiateConcurrency > 0 {
		t.initiateConcurrency = cfg.InitiateConcurrency
	} else {
		t.initiateConcurrency = defaultPeerFailoverInitiateConcurrency
	}
	if cfg.Now != nil {
		t.now = cfg.Now
	} else {
		t.now = time.Now
	}
}

// ActiveRemotePeer returns the currently preferred initiator remote address
// for connName, or "" when the authored primary address is active (#19368).
func (m *Manager) ActiveRemotePeer(connName string) string {
	return m.activeRemotePeer(connName)
}

// MultiAddrTargets returns the sorted active, initiator-capable multi-address
// connections rendered by ipsecCfg under passiveVPNs (#19368). Single-address,
// responder-only, HA-standby passive, establish-tunnels responder-only, and
// render-skipped connections are excluded so failover monitoring never touches
// them.
func (m *Manager) MultiAddrTargets(ipsecCfg *config.IPsecConfig, passiveVPNs map[string]bool) []MultiAddrTarget {
	if ipsecCfg == nil || len(ipsecCfg.VPNs) == 0 {
		return nil
	}
	_, _, _, _, targets, _, err := m.renderConfigDetailed(ipsecCfg, true, nil, passiveVPNs, nil)
	if err != nil {
		return nil
	}
	return targets
}

// EvaluatePeerFailover inspects live SAs via swanctl --list-sas and returns
// every active multi-address connection that should rotate to its next backup
// peer (#19368). Connections with an established/installed SA never rotate,
// and idle on-traffic connections with no active dial attempt never rotate.
func (m *Manager) EvaluatePeerFailover(ipsecCfg *config.IPsecConfig, passiveVPNs map[string]bool) ([]PeerFailoverDecision, error) {
	return m.evaluatePeerFailoverForTargets(m.MultiAddrTargets(ipsecCfg, passiveVPNs))
}

// EvaluatePeerFailoverForTargets evaluates peer failover health for a
// caller-computed MultiAddrTargets slice without writing xpf.conf or reloading
// charon (#19627, #19886).
func (m *Manager) EvaluatePeerFailoverForTargets(targets []MultiAddrTarget) ([]PeerFailoverDecision, error) {
	return m.evaluatePeerFailoverForTargets(targets)
}

func (m *Manager) evaluatePeerFailoverForTargets(targets []MultiAddrTarget) ([]PeerFailoverDecision, error) {
	t := m.failoverTracker()
	if len(targets) == 0 {
		t.prune(nil)
		return nil, nil
	}
	sas, err := m.listSAsForTerminate()
	if err != nil {
		return nil, err
	}
	initOutReq := m.listOnTrafficDialCounters(targets, sas)
	return m.evaluatePeerFailoverWithSAsAndCounters(t.nowTime(), targets, sas, initOutReq), nil
}

// ReconcilePeerFailover runs one multi-address gateway failover pass (#19368):
// it evaluates live SA health, stages rotated remote_addrs peer overrides so
// the next backup peer is first (keeping every configured address in
// remote_addrs for responder matching), and applies them through
// ApplyGeneration. Active peer state is committed and persisted ONLY for
// connections whose candidate rotation actually promoted (never on rollback or
// indeterminate reload), and post-apply initiation runs only when the
// candidate is proven loaded and the connection has no failed teardown debt.
func (m *Manager) ReconcilePeerFailover(ipsecCfg *config.IPsecConfig, generation string, hooks ApplyHooks) ([]PeerFailoverDecision, error) {
	targets := m.MultiAddrTargets(ipsecCfg, hooks.PassiveVPNs)
	return m.ReconcilePeerFailoverForTargets(ipsecCfg, targets, generation, hooks)
}

// ReconcilePeerFailoverForTargets runs ReconcilePeerFailover using a
// caller-computed MultiAddrTargets slice so periodic daemon ticks avoid
// rendering swanctl config twice per poll (#19627, #19629).
func (m *Manager) ReconcilePeerFailoverForTargets(ipsecCfg *config.IPsecConfig, targets []MultiAddrTarget, generation string, hooks ApplyHooks) ([]PeerFailoverDecision, error) {
	decisions, err := m.EvaluatePeerFailoverForTargets(targets)
	if err != nil || len(decisions) == 0 {
		return decisions, err
	}
	return m.ApplyPeerFailoverDecisions(ipsecCfg, decisions, generation, hooks)
}

// ApplyPeerFailoverDecisions stages and applies a non-empty set of peer
// rotation decisions through applyGenerationWithPeerOverrides (#19368, #19886).
// Splitting evaluation from application lets callers bracket generation
// sequence counters only when an actual rotation apply will run.
func (m *Manager) ApplyPeerFailoverDecisions(ipsecCfg *config.IPsecConfig, decisions []PeerFailoverDecision, generation string, hooks ApplyHooks) ([]PeerFailoverDecision, error) {
	return m.ApplyPeerFailoverDecisionsContext(context.Background(), ipsecCfg, decisions, generation, hooks)
}

// ApplyPeerFailoverDecisionsContext behaves like ApplyPeerFailoverDecisions
// while bounding post-rotation initiations by ctx cancellation and the
// per-tick initiate budget (#20324).
func (m *Manager) ApplyPeerFailoverDecisionsContext(ctx context.Context, ipsecCfg *config.IPsecConfig, decisions []PeerFailoverDecision, generation string, hooks ApplyHooks) ([]PeerFailoverDecision, error) {
	if len(decisions) == 0 {
		return nil, nil
	}

	overrides := make(map[string]string, len(decisions))
	for _, d := range decisions {
		overrides[d.ConnName] = d.ToPeer
	}

	res, applyErr := m.applyGenerationWithPeerOverrides(ipsecCfg, generation, hooks, overrides)
	if !res.promoted {
		return nil, applyErr
	}

	var applied []PeerFailoverDecision
	for _, d := range decisions {
		if res.promotedPeers[d.ConnName] == d.ToPeer {
			applied = append(applied, d)
		}
	}
	if len(applied) == 0 {
		// Defensive backstop (#20597): never silently drop deferred eager tasks
		// if a candidate-proven outcome yielded them even when no rotation
		// decision matched promotedPeers.
		if (applyErr == nil || res.candidateProven) && len(res.deferredEagerTasks) > 0 {
			var fallbackTasks []failoverInitTask
			seen := make(map[string]bool, len(res.deferredEagerTasks))
			for _, task := range res.deferredEagerTasks {
				if res.failedTeardown[task.connName] || seen[task.child] {
					continue
				}
				seen[task.child] = true
				fallbackTasks = append(fallbackTasks, task)
			}
			if len(fallbackTasks) > 0 {
				m.runFailoverInitiateWave(ctx, m.failoverTracker(), fallbackTasks)
			}
		}
		return nil, applyErr
	}

	t := m.failoverTracker()
	now := t.nowTime()
	t.recordRotations(now, applied)
	for _, d := range applied {
		slog.Warn("IPsec multi-address gateway failed over to backup peer",
			"connection", d.ConnName, "from_peer", d.FromPeer, "to_peer", d.ToPeer)
	}

	// Gate post-apply initiation on a proven loaded candidate (applyErr == nil
	// or candidateProven) and skip any connection with failed teardown debt
	// (#6542/#17882).
	if applyErr != nil && !res.candidateProven {
		return applied, applyErr
	}

	// #20324, #20597: collect all post-rotation children — starting with any
	// eager children deferred out of settleAfterReloadWithResult so rotated
	// live immediate-mode gateways never initiate serially before the budget
	// wave starts — deduplicate by child name, and run them through one shared
	// bounded concurrent worker pool.
	var tasks []failoverInitTask
	seenChild := make(map[string]bool, len(res.deferredEagerTasks))
	for _, task := range res.deferredEagerTasks {
		if res.failedTeardown[task.connName] || seenChild[task.child] {
			continue
		}
		seenChild[task.child] = true
		tasks = append(tasks, task)
	}
	var missingImmediate []PeerFailoverDecision
	for _, d := range applied {
		if res.failedTeardown[d.ConnName] {
			continue
		}
		if !d.HasImmediate {
			for _, child := range d.InitiateChildren {
				if seenChild[child] {
					continue
				}
				seenChild[child] = true
				tasks = append(tasks, failoverInitTask{
					connName:    d.ConnName,
					child:       child,
					isImmediate: false,
				})
			}
		} else if len(d.InitiateChildren) > 0 {
			missingImmediate = append(missingImmediate, d)
		}
	}
	if len(missingImmediate) > 0 {
		if postSAs, lerr := m.listSAsForTerminate(); lerr == nil {
			postStates := summarizeConnSAStates(postSAs)
			for _, d := range missingImmediate {
				st := postStates[d.ConnName]
				if st.hasEstablished || st.hasConnecting {
					continue
				}
				for _, child := range d.InitiateChildren {
					if seenChild[child] {
						continue
					}
					seenChild[child] = true
					tasks = append(tasks, failoverInitTask{
						connName:    d.ConnName,
						child:       child,
						isImmediate: true,
					})
				}
			}
		}
	}

	initErr := m.runFailoverInitiateWave(ctx, t, tasks)
	return applied, errors.Join(applyErr, initErr)
}

// DrainDeferredFailoverInitiatesContext drains any post-rotation failover
// child initiations deferred by an earlier tick's budget cap, using the same
// bounded concurrent worker pool and ctx cancellation (#20324). Returns nil
// immediately with zero swanctl overhead when no deferred children are queued.
func (m *Manager) DrainDeferredFailoverInitiatesContext(ctx context.Context, targets []MultiAddrTarget) error {
	t := m.existingFailoverTracker()
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if len(t.deferredInits) == 0 {
		t.mu.Unlock()
		return nil
	}
	targetMap := make(map[string]MultiAddrTarget, len(targets))
	for _, target := range targets {
		targetMap[target.ConnName] = target
	}
	var tasks []failoverInitTask
	for child, task := range t.deferredInits {
		target, ok := targetMap[task.connName]
		if !ok || !slices.Contains(target.ChildNames, child) {
			t.deleteDeferredChildLocked(child)
			continue
		}
		tasks = append(tasks, task)
	}
	t.mu.Unlock()
	if len(tasks) == 0 {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].connName != tasks[j].connName {
			return tasks[i].connName < tasks[j].connName
		}
		return tasks[i].child < tasks[j].child
	})

	// Drop deferred tasks that already have positive active evidence before
	// launching new initiations. Immediate children require child-specific
	// active SA evidence so a connecting or established sibling cannot erase
	// an unstarted child's persisted retry (#20753).
	if sas, err := m.listSAsForTerminate(); err == nil {
		saStates := summarizeConnSAStates(sas)
		activeChildren := summarizeActiveChildSAs(sas)
		var liveTasks []failoverInitTask
		var clearedImmediate []string
		t.mu.Lock()
		for _, task := range tasks {
			if task.isImmediate {
				if activeChildren[task.child] {
					t.deleteDeferredChildLocked(task.child)
					clearedImmediate = append(clearedImmediate, task.child)
					continue
				}
				liveTasks = append(liveTasks, task)
				continue
			}
			st := saStates[task.connName]
			if activeChildren[task.child] || st.hasEstablished || st.hasConnecting {
				t.deleteDeferredChildLocked(task.child)
				continue
			}
			liveTasks = append(liveTasks, task)
		}
		t.mu.Unlock()
		if len(clearedImmediate) > 0 {
			m.settlePendingInitiateChildren(clearedImmediate, nil, nil, false)
		}
		tasks = liveTasks
	}
	if len(tasks) == 0 {
		return nil
	}
	return m.runFailoverInitiateWave(ctx, t, tasks)
}

func (m *Manager) runFailoverInitiateWave(ctx context.Context, t *peerFailoverTracker, tasks []failoverInitTask) error {
	if len(tasks) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	budget, concurrency := t.initiateLimits()
	if err := ctx.Err(); err != nil {
		var deferredImmediate []string
		t.mu.Lock()
		for _, task := range tasks {
			t.putDeferredLocked(task)
			if task.isImmediate {
				deferredImmediate = append(deferredImmediate, task.child)
			}
		}
		t.mu.Unlock()
		if len(deferredImmediate) > 0 {
			m.settlePendingInitiateChildren(nil, deferredImmediate, nil, false)
		}
		return err
	}

	workers := len(tasks)
	if workers > concurrency {
		workers = concurrency
	}
	deadline := time.Now().Add(budget)
	wctx, wcancel := context.WithDeadline(ctx, deadline)
	defer wcancel()

	var nextMu sync.Mutex
	nextIdx := 0
	errs := make([]error, len(tasks))
	outcomes := make([]failoverWaveOutcome, len(tasks))
	launchedAt := make([]time.Time, len(tasks))

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				nextMu.Lock()
				idx := nextIdx
				if idx >= len(tasks) {
					nextMu.Unlock()
					return
				}
				rem := time.Until(deadline)
				// Always allow the initial concurrent wave (idx < workers) while
				// ctx is live; stop launching further waves once the budget is
				// exhausted or less than 1 s remains on a >=1 s budget so a new
				// wave cannot overhang past the tick budget (#20324).
				stopForBudget := wctx.Err() != nil ||
					(idx >= workers && (rem <= 0 || (budget >= time.Second && rem < time.Second)))
				if stopForBudget {
					for j := idx; j < len(tasks); j++ {
						if ctx.Err() != nil {
							outcomes[j] = waveOutcomeParentCanceled
						} else {
							outcomes[j] = waveOutcomeUnstarted
						}
					}
					nextIdx = len(tasks)
					nextMu.Unlock()
					return
				}
				nextIdx++
				nextMu.Unlock()

				timeoutSec := 5
				if budget >= time.Second {
					secs := int((rem + time.Second - 1) / time.Second)
					if secs < 1 {
						secs = 1
					}
					if secs < timeoutSec {
						timeoutSec = secs
					}
				}
				launchedAt[idx] = t.nowTime()
				launched, err := m.initiateConnectionContextLaunched(wctx, tasks[idx].child, timeoutSec)
				if err != nil {
					switch {
					case ctx.Err() != nil:
						outcomes[idx] = waveOutcomeParentCanceled
						errs[idx] = err
					case wctx.Err() != nil && launched:
						// Launched against the peer and expired on the local wave
						// budget with a live parent ctx (#20749): advance failover
						// state rather than deferring indefinitely as untested.
						outcomes[idx] = waveOutcomeLaunchedTimedOut
					case wctx.Err() != nil:
						outcomes[idx] = waveOutcomeUnstarted
					default:
						outcomes[idx] = waveOutcomeCompleted
						errs[idx] = err
					}
				} else {
					outcomes[idx] = waveOutcomeCompleted
				}
			}
		}()
	}
	wg.Wait()

	onTrafficAttempted := make(map[string]bool)
	onTrafficFailed := make(map[string]bool)
	launchedTimedOut := make(map[string]time.Time)
	hasDeferredConn := make(map[string]bool)
	var deferredTasks []failoverInitTask
	var deferredChildNames []string
	var completedChildren []string
	var succeededImmediate []string
	var failedImmediate []string
	var initErrs []error
	for i, task := range tasks {
		switch outcomes[i] {
		case waveOutcomeUnstarted, waveOutcomeParentCanceled:
			hasDeferredConn[task.connName] = true
			deferredTasks = append(deferredTasks, task)
			deferredChildNames = append(deferredChildNames, task.child)
			if task.isImmediate {
				failedImmediate = append(failedImmediate, task.child)
			}
			if errs[i] != nil {
				initErrs = append(initErrs, errs[i])
			}
		case waveOutcomeLaunchedTimedOut:
			completedChildren = append(completedChildren, task.child)
			if prev, ok := launchedTimedOut[task.connName]; !ok || launchedAt[i].Before(prev) {
				launchedTimedOut[task.connName] = launchedAt[i]
			}
			if task.isImmediate {
				failedImmediate = append(failedImmediate, task.child)
			}
		default:
			completedChildren = append(completedChildren, task.child)
			if task.isImmediate {
				if errs[i] != nil {
					failedImmediate = append(failedImmediate, task.child)
				} else {
					succeededImmediate = append(succeededImmediate, task.child)
				}
			} else {
				onTrafficAttempted[task.connName] = true
				if errs[i] != nil {
					onTrafficFailed[task.connName] = true
				}
			}
			if errs[i] != nil {
				initErrs = append(initErrs, errs[i])
			}
		}
	}

	t.mu.Lock()
	for _, child := range completedChildren {
		t.deleteDeferredChildLocked(child)
	}
	for _, task := range deferredTasks {
		t.putDeferredLocked(task)
	}
	t.mu.Unlock()

	// Only mark on-traffic connections that actually ran an initiate against
	// the backup peer; budget-skipped connections stay untouched so they are
	// never rotated off an untested healthy backup (#20324).
	for connName := range onTrafficAttempted {
		if !hasDeferredConn[connName] || onTrafficFailed[connName] {
			t.recordPostRotationDial(connName, onTrafficFailed[connName])
		}
	}
	for connName, ts := range launchedTimedOut {
		if !hasDeferredConn[connName] {
			t.recordPostRotationLaunchedTimeout(connName, ts)
		}
	}
	if len(succeededImmediate) > 0 || len(failedImmediate) > 0 {
		m.settlePendingInitiateChildren(succeededImmediate, failedImmediate, nil, false)
	}
	if len(deferredChildNames) > 0 {
		slog.Warn("IPsec peer failover post-rotation initiate budget reached; deferring remaining children to next tick (#20324)",
			"deferred_children", deferredChildNames, "budget", budget)
	}
	return errors.Join(initErrs...)
}

func (t *peerFailoverTracker) initiateLimits() (time.Duration, int) {
	t.mu.Lock()
	budget := t.initiateBudget
	concurrency := t.initiateConcurrency
	t.mu.Unlock()
	if budget <= 0 {
		budget = DefaultPeerFailoverInitiateBudget
	}
	if concurrency <= 0 {
		concurrency = defaultPeerFailoverInitiateConcurrency
	}
	return budget, concurrency
}

func (m *Manager) failoverTracker() *peerFailoverTracker {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failover == nil {
		m.failover = &peerFailoverTracker{
			timeout:    DefaultPeerFailoverTimeout,
			maxBackoff: DefaultPeerFailoverMaxBackoff,
			now:        time.Now,
		}
	}
	return m.failover
}

func (t *peerFailoverTracker) nowTime() time.Time {
	t.mu.Lock()
	fn := t.now
	t.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// PrunePeerFailoverTargets drops tracked failover health for any connection
// no longer present in targets or whose effective target identity changed
// (#19627). Purely in-memory with zero swanctl overhead, preserving #19368
// zero-polling on disarmed or single-address configurations.
func (m *Manager) PrunePeerFailoverTargets(targets []MultiAddrTarget) {
	t := m.existingFailoverTracker()
	if t == nil {
		return
	}
	t.pruneTargets(targets)
}

func (m *Manager) existingFailoverTracker() *peerFailoverTracker {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	t := m.failover
	m.mu.Unlock()
	return t
}

func (m *Manager) reconcileFailoverTrackerAfterPromotion(out reloadOutcome, changed []string) {
	t := m.existingFailoverTracker()
	if t == nil {
		return
	}
	keep := make(map[string]bool, len(out.names))
	for name := range out.names {
		if out.passiveConns[name] {
			continue
		}
		if out.validMultiAddrPeers != nil && len(out.validMultiAddrPeers[name]) < 2 {
			continue
		}
		keep[name] = true
	}
	for _, name := range changed {
		if strings.TrimSpace(out.appliedPeers[name]) == "" {
			delete(keep, name)
		}
	}
	t.prune(keep)
}

func (t *peerFailoverTracker) pruneTargets(targets []MultiAddrTarget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) == 0 && len(t.deferredInits) == 0 {
		return
	}
	if len(targets) == 0 {
		clear(t.entries)
		t.clearAllDeferredLocked()
		return
	}
	keepIDs := make(map[string]string, len(targets))
	for _, target := range targets {
		keepIDs[target.ConnName] = peerFailoverTargetIdentity(target)
	}
	for name, entry := range t.entries {
		id, ok := keepIDs[name]
		if !ok || entry == nil || entry.targetIdentity != id {
			delete(t.entries, name)
			t.clearDeferredForConnLocked(name)
		}
	}
	t.pruneDeferredExceptIDsLocked(keepIDs)
}

func peerFailoverTargetIdentity(target MultiAddrTarget) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(target.LocalAddr))
	b.WriteByte('\x00')
	if target.HasImmediate {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte('\x00')
	for i, a := range target.Addrs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strings.TrimSpace(a))
	}
	b.WriteByte('\x00')
	for i, c := range target.ChildNames {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	b.WriteByte('\x00')
	for i, c := range target.ImmediateChildren {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	return b.String()
}

func (t *peerFailoverTracker) prune(keep map[string]bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) == 0 && len(t.deferredInits) == 0 {
		return
	}
	for name := range t.entries {
		if !keep[name] {
			delete(t.entries, name)
			t.clearDeferredForConnLocked(name)
		}
	}
	t.pruneDeferredExceptLocked(keep)
}

func (t *peerFailoverTracker) recordRotations(now time.Time, decisions []PeerFailoverDecision) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[string]*peerFailoverEntry, len(decisions))
	}
	for _, d := range decisions {
		t.clearDeferredForConnLocked(d.ConnName)
		e := t.entries[d.ConnName]
		if e == nil {
			e = &peerFailoverEntry{}
			t.entries[d.ConnName] = e
		}
		e.lastFailoverAt = now
		e.unhealthySince = now
		e.sawConnecting = false
		e.sawDialFailure = false
		e.hasInitOutReqBaseline = false
		e.consecutiveFails++
	}
}

// recordPostRotationDial records that an on-traffic rotation actively dialed
// its newly selected backup peer (#20117). If the backup establishes before
// the next poll, hasEstablished clears both flags; if the backup rejects or
// disappears between polls, the next poll rotates off it after cooldown.
func (t *peerFailoverTracker) recordPostRotationDial(connName string, failed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[connName]
	if e == nil {
		return
	}
	if failed {
		e.sawDialFailure = true
	} else {
		e.sawConnecting = true
	}
}

// recordChildInitiateFailure marks any tracked multi-address gateway owning
// childName as having experienced an explicit initiation failure (#20117), so
// fast sub-poll rejections rotate without waiting for a sampled CONNECTING SA.
func (m *Manager) recordChildInitiateFailure(childName string) {
	t := m.existingFailoverTracker()
	if t == nil || childName == "" {
		return
	}
	now := t.nowTime()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.entries {
		if e == nil {
			continue
		}
		if slices.Contains(e.childNames, childName) {
			e.sawDialFailure = true
			if e.unhealthySince.IsZero() {
				e.unhealthySince = now
			}
		}
	}
}

// listOnTrafficDialCounters queries strongSwan's per-connection IKE counters
// (`swanctl --counters --all --raw`) only when at least one on-traffic
// multi-address target currently has no live SA, allowing sub-poll rejected
// trap dials to be distinguished from genuinely idle tunnels (#20117). Errors
// (such as an unloaded counters plugin) degrade cleanly to nil.
func (m *Manager) listOnTrafficDialCounters(targets []MultiAddrTarget, sas []SAStatus) map[string]uint64 {
	saStates := summarizeConnSAStates(sas)
	needCounters := false
	for _, target := range targets {
		if len(target.Addrs) < 2 || target.HasImmediate {
			continue
		}
		st := saStates[target.ConnName]
		if !st.hasEstablished && !st.hasConnecting {
			needCounters = true
			break
		}
	}
	if !needCounters {
		return nil
	}
	out, _, err := m.scSplit("--counters", "--all", "--raw")
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseCountersInitOutReqRaw(string(out))
}

// parseCountersInitOutReqRaw extracts per-connection `ike-init-out-req` counts
// from `swanctl --counters --all --raw` output (#20117). Returns a non-nil
// (possibly empty) map whenever a valid `counters` section is parsed so callers
// can distinguish an idle `counters {}` reply from an unavailable plugin (nil).
func parseCountersInitOutReqRaw(out string) map[string]uint64 {
	r := strings.NewReplacer("{", " { ", "}", " } ")
	toks := strings.Fields(r.Replace(out))
	var stack []string
	var counts map[string]uint64
	for i, tok := range toks {
		switch tok {
		case "{":
			name := ""
			if i > 0 && toks[i-1] != "{" && toks[i-1] != "}" && !strings.Contains(toks[i-1], "=") {
				name = toks[i-1]
			}
			if name == "counters" && counts == nil {
				counts = make(map[string]uint64)
			}
			stack = append(stack, name)
		case "}":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			if len(stack) >= 2 && stack[len(stack)-2] == "counters" && stack[len(stack)-1] != "" {
				if val, ok := strings.CutPrefix(tok, "ike-init-out-req="); ok {
					if n, err := strconv.ParseUint(val, 10, 64); err == nil {
						if counts == nil {
							counts = make(map[string]uint64)
						}
						counts[stack[len(stack)-1]] = n
					}
				}
			}
		}
	}
	return counts
}

// evaluatePeerFailoverWithSAs advances failover health tracking for targets
// using the supplied SA snapshot and monotonic clock reading.
func (m *Manager) evaluatePeerFailoverWithSAs(now time.Time, targets []MultiAddrTarget, sas []SAStatus) []PeerFailoverDecision {
	return m.evaluatePeerFailoverWithSAsAndCounters(now, targets, sas, nil)
}

// evaluatePeerFailoverWithSAsAndCounters advances failover health tracking
// using live SA state plus optional per-connection `ike-init-out-req` counters
// so sub-poll rejected on-traffic dials trigger failover while genuinely idle
// tunnels never rotate (#20117).
func (m *Manager) evaluatePeerFailoverWithSAsAndCounters(now time.Time, targets []MultiAddrTarget, sas []SAStatus, initOutReq map[string]uint64) []PeerFailoverDecision {
	saStates := summarizeConnSAStates(sas)
	activeChildren := summarizeActiveChildSAs(sas)
	activePeers := m.snapshotActiveRemotePeers()
	t := m.failoverTracker()
	t.mu.Lock()
	defer t.mu.Unlock()

	keep := make(map[string]bool, len(targets))
	for _, target := range targets {
		keep[target.ConnName] = true
	}
	for name := range t.entries {
		if !keep[name] {
			delete(t.entries, name)
			t.clearDeferredForConnLocked(name)
		}
	}
	t.pruneDeferredExceptLocked(keep)
	if t.entries == nil && len(targets) > 0 {
		t.entries = make(map[string]*peerFailoverEntry, len(targets))
	}

	timeout := t.timeout
	if timeout <= 0 {
		timeout = DefaultPeerFailoverTimeout
	}
	maxBackoff := t.maxBackoff
	if maxBackoff < timeout {
		maxBackoff = timeout
	}

	var decisions []PeerFailoverDecision
	for _, target := range targets {
		if len(target.Addrs) < 2 {
			continue
		}
		targetID := peerFailoverTargetIdentity(target)
		entry := t.entries[target.ConnName]
		if entry == nil || entry.targetIdentity != targetID {
			t.clearDeferredForConnLocked(target.ConnName)
			entry = &peerFailoverEntry{
				targetIdentity: targetID,
				childNames:     slices.Clone(target.ChildNames),
			}
			t.entries[target.ConnName] = entry
		} else {
			entry.childNames = slices.Clone(target.ChildNames)
		}

		// #19401: guard against backward wall-clock jumps in non-monotonic
		// test or stepped clocks by re-anchoring timestamps cleanly.
		if !entry.unhealthySince.IsZero() && now.Before(entry.unhealthySince) {
			entry.unhealthySince = now
		}
		if !entry.lastFailoverAt.IsZero() && now.Before(entry.lastFailoverAt) {
			entry.lastFailoverAt = now
		}

		saState := saStates[target.ConnName]
		hasEstablished, hasConnecting := saState.hasEstablished, saState.hasConnecting
		if hasEstablished {
			t.clearEstablishedDeferredForConnLocked(target.ConnName, activeChildren)
			entry.unhealthySince = time.Time{}
			entry.sawConnecting = false
			entry.sawDialFailure = false
			entry.consecutiveFails = 0
			if cur, ok := initOutReq[target.ConnName]; ok {
				entry.lastInitOutReq = cur
				entry.hasInitOutReqBaseline = true
			} else {
				entry.hasInitOutReqBaseline = false
			}
			continue
		}

		// #20324: do not rotate away from a newly promoted peer while its
		// initial post-rotation dial is still queued for next-tick drain.
		if t.hasDeferredForConnLocked(target.ConnName) {
			continue
		}

		if !hasConnecting && !target.HasImmediate && initOutReq != nil {
			// When a valid `counters` section is returned and target.ConnName
			// is absent (e.g. `counters {}` on an untouched idle connection),
			// cur is 0 and seeds baseline 0 so the very first rejected trap
			// dial (cur == 1 > 0) triggers failover (#20117).
			cur := initOutReq[target.ConnName]
			switch {
			case !entry.hasInitOutReqBaseline:
				// Seed baseline without false-triggering on historical
				// charon counters from an earlier established session or
				// pre-restart tenure. Any subsequent advance cur > baseline
				// with no live SA proves a sub-poll failed dial (#20117).
				entry.lastInitOutReq = cur
				entry.hasInitOutReqBaseline = true
			case cur > entry.lastInitOutReq:
				entry.sawDialFailure = true
				entry.lastInitOutReq = cur
			case cur < entry.lastInitOutReq:
				// Charon restarted and reset counters; non-zero count
				// without a live SA means a post-restart dial failed.
				if cur > 0 {
					entry.sawDialFailure = true
				}
				entry.lastInitOutReq = cur
			}
		}

		curIdx := activePeerIndex(target.Addrs, activePeers[target.ConnName])
		currentPeer := target.Addrs[curIdx]
		nextPeer := target.Addrs[(curIdx+1)%len(target.Addrs)]
		dwell := peerFailoverDwell(timeout, maxBackoff, len(target.Addrs), entry.consecutiveFails)

		shouldRotate := false
		switch {
		case hasConnecting:
			entry.sawConnecting = true
			if entry.unhealthySince.IsZero() {
				entry.unhealthySince = now
			}
			if now.Sub(entry.unhealthySince) >= dwell && failoverCooldownElapsed(now, entry.lastFailoverAt, dwell) {
				shouldRotate = true
			}
		case entry.sawConnecting || (!target.HasImmediate && entry.sawDialFailure):
			// A dial attempt disappeared or an on-traffic dial was rejected
			// without establishing (e.g. keyingtries exhausted,
			// NO_PROPOSAL_CHOSEN/AUTH_FAILED, DNS failure, or sub-poll
			// trap-triggered dial seen via counters). Immediate targets with
			// only sawDialFailure fall through to target.HasImmediate so
			// initial dwell is preserved (#20117).
			if entry.unhealthySince.IsZero() {
				entry.unhealthySince = now
			}
			if failoverCooldownElapsed(now, entry.lastFailoverAt, dwell) {
				shouldRotate = true
			}
		case target.HasImmediate:
			// Active establish-tunnels immediately connection has no SA at all.
			if entry.unhealthySince.IsZero() {
				entry.unhealthySince = now
			}
			if now.Sub(entry.unhealthySince) >= dwell && failoverCooldownElapsed(now, entry.lastFailoverAt, dwell) {
				shouldRotate = true
			}
		default:
			// Idle on-traffic tunnel with no dial attempt in progress.
			entry.unhealthySince = time.Time{}
		}

		if shouldRotate {
			initChildren := target.ChildNames
			if target.HasImmediate {
				initChildren = target.ImmediateChildren
			}
			decisions = append(decisions, PeerFailoverDecision{
				ConnName:         target.ConnName,
				FromPeer:         currentPeer,
				ToPeer:           nextPeer,
				HasImmediate:     target.HasImmediate,
				InitiateChildren: slices.Clone(initChildren),
			})
		}
	}
	return decisions
}

// extractMultiAddrTargets projects surviving gatewayConn groups into sorted
// MultiAddrTarget entries for active, initiator-capable multi-address
// connections, and returns the map of valid multi-address peer lists for
// stale active_remote_peers pruning (#19368).
func extractMultiAddrTargets(groups map[string]*gatewayConn, groupOrder []string) ([]MultiAddrTarget, map[string][]string) {
	var targets []MultiAddrTarget
	validPeers := make(map[string][]string)
	for _, key := range groupOrder {
		gc := groups[key]
		if gc == nil || responderOnlyGateway(gc.gw) {
			continue
		}
		addrs := dialableRemoteAddrsForLocal(gc.remoteAddrs, gc.localAddr)
		if len(addrs) < 2 {
			continue
		}
		validPeers[gc.name] = addrs
		if !gc.hasActive {
			continue
		}
		var childNames []string
		var immChildren []string
		seenChild := make(map[string]bool, len(gc.children))
		seenImm := make(map[string]bool, len(gc.children))
		for _, child := range gc.children {
			if child.StartAction == "" {
				continue
			}
			name := sanitizeSwanctlValue(child.Name)
			if name == "" {
				continue
			}
			if !seenChild[name] {
				seenChild[name] = true
				childNames = append(childNames, name)
			}
			if strings.Contains(child.StartAction, "start") && !seenImm[name] {
				seenImm[name] = true
				immChildren = append(immChildren, name)
			}
		}
		if len(childNames) == 0 {
			continue
		}
		sort.Strings(childNames)
		sort.Strings(immChildren)
		targets = append(targets, MultiAddrTarget{
			ConnName:          gc.name,
			LocalAddr:         gc.localAddr,
			Addrs:             addrs,
			HasImmediate:      gc.hasImmediate,
			ChildNames:        childNames,
			ImmediateChildren: immChildren,
		})
	}
	return targets, validPeers
}

// orderRemoteAddrsForLocal rotates the effective compatible initiator peer to
// index 0 of addrs while preserving every authored address for responder
// matching (#19368, #19628). When preferred is compatible with localAddr it is
// placed first; otherwise the first compatible candidate in authored order is
// placed first (including single-compatible-peer lists and local-family edits).
func orderRemoteAddrsForLocal(addrs []string, localAddr, preferred string) []string {
	if len(addrs) <= 1 {
		return addrs
	}
	dialable := dialableRemoteAddrsForLocal(addrs, localAddr)
	if len(dialable) == 0 {
		return orderRemoteAddrs(addrs, preferred)
	}
	preferred = strings.TrimSpace(preferred)
	if preferred != "" && slices.Contains(dialable, preferred) {
		return orderRemoteAddrs(addrs, preferred)
	}
	return orderRemoteAddrs(addrs, dialable[0])
}

// orderRemoteAddrs rotates preferred to index 0 of addrs while preserving all
// configured addresses in cyclic order (#19368). Because charon dials only
// remote_addrs[0] as initiator while matching any entry as responder, moving
// the active peer first enables initiator failover without breaking responder
// matching or ExpectedLoadedConns multiset equality.
func orderRemoteAddrs(addrs []string, preferred string) []string {
	preferred = strings.TrimSpace(preferred)
	if len(addrs) <= 1 || preferred == "" {
		return addrs
	}
	idx := -1
	for i, a := range addrs {
		if strings.TrimSpace(a) == preferred {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return addrs
	}
	out := make([]string, 0, len(addrs))
	out = append(out, addrs[idx:]...)
	out = append(out, addrs[:idx]...)
	return out
}

// dialableRemoteAddrsForLocal returns distinct, non-empty, non-wildcard
// endpoints from addrs in authored order, excluding literal peer IPs whose
// address family conflicts with a concrete localAddr IP (#19368). Hostname
// peers stay eligible because DNS resolution determines their address family.
func dialableRemoteAddrsForLocal(addrs []string, localAddr string) []string {
	localIP, hasLocalIP := parseConcreteLocalIP(localAddr)
	var out []string
	seen := make(map[string]bool, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" || config.IsAnyIPsecSelector(a) || seen[a] {
			continue
		}
		if hasLocalIP {
			if peerIP, err := netip.ParseAddr(a); err == nil {
				if peerIP.Unmap().Is4() != localIP.Unmap().Is4() {
					continue
				}
			}
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// parseConcreteLocalIP parses a concrete non-unspecified IP literal from
// localAddr, stripping any trailing %zone suffix.
func parseConcreteLocalIP(localAddr string) (netip.Addr, bool) {
	s := strings.TrimSpace(localAddr)
	if s == "" {
		return netip.Addr{}, false
	}
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.IsValid() || ip.IsUnspecified() {
		return netip.Addr{}, false
	}
	return ip, true
}

// remoteAddrsOrderEqual reports whether a and b contain the same connection
// names with identical ordered RemoteAddrs lists (#19368). Used by
// probeReload17882 to disambiguate same-digest remote_addrs rotations where
// LoadedConns.Equal (multiset) matches both prior and candidate.
func remoteAddrsOrderEqual(a, b LoadedConns) bool {
	if len(a) != len(b) {
		return false
	}
	for name, ac := range a {
		bc, ok := b[name]
		if !ok {
			return false
		}
		if ac == nil {
			ac = &LoadedConn{}
		}
		if bc == nil {
			bc = &LoadedConn{}
		}
		if !slices.Equal(ac.RemoteAddrs, bc.RemoteAddrs) {
			return false
		}
	}
	return true
}

func activePeerIndex(addrs []string, preferred string) int {
	preferred = strings.TrimSpace(preferred)
	if preferred == "" {
		return 0
	}
	for i, a := range addrs {
		if strings.TrimSpace(a) == preferred {
			return i
		}
	}
	return 0
}

func peerFailoverDwell(timeout, maxBackoff time.Duration, peerCount, consecutiveFails int) time.Duration {
	if peerCount <= 0 || consecutiveFails < peerCount {
		return timeout
	}
	rounds := consecutiveFails / peerCount
	if rounds > 6 {
		rounds = 6
	}
	dwell := timeout << rounds
	if dwell <= 0 || dwell > maxBackoff {
		return maxBackoff
	}
	return dwell
}

func failoverCooldownElapsed(now, lastFailoverAt time.Time, dwell time.Duration) bool {
	return lastFailoverAt.IsZero() || now.Sub(lastFailoverAt) >= dwell
}

func isConnectingSAState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "CONNECTING", "CREATED", "INSTALLING":
		return true
	default:
		return false
	}
}

type connSAStateSummary struct {
	hasEstablished bool
	hasConnecting  bool
}

// summarizeConnSAStates indexes SA states by effective connection name
// (ConnectionName falling back to Name) in a single O(S) pass (#19629).
// Established and connecting flags are ORed independently so callers preserve
// established-over-connecting precedence across mixed child SAs.
func summarizeConnSAStates(sas []SAStatus) map[string]connSAStateSummary {
	if len(sas) == 0 {
		return nil
	}
	summary := make(map[string]connSAStateSummary, len(sas))
	for _, sa := range sas {
		saConn := sa.ConnectionName
		if saConn == "" {
			saConn = sa.Name
		}
		if saConn == "" {
			continue
		}
		st := summary[saConn]
		if isActiveSAState(sa.State) {
			st.hasEstablished = true
		} else if isConnectingSAState(sa.State) {
			st.hasConnecting = true
		} else {
			continue
		}
		summary[saConn] = st
	}
	return summary
}

func (m *Manager) effectiveRemotePeer(connName string, overrides map[string]string) string {
	if overrides != nil {
		if peer, ok := overrides[connName]; ok {
			return peer
		}
	}
	return m.activeRemotePeer(connName)
}

func (m *Manager) snapshotActiveRemotePeers() map[string]string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seedFromStateLocked()
	return m.cloneActiveRemotePeersLocked()
}

func (m *Manager) activeRemotePeer(connName string) string {
	if m == nil || connName == "" {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seedFromStateLocked()
	if m.activeRemotePeers == nil {
		return ""
	}
	return m.activeRemotePeers[connName]
}

// applyPromotedRemotePeersLocked commits staged candidate peer overrides for
// connections present in newNames and prunes stale entries (#19368). When
// validMultiAddrPeers is non-nil (normal apply or clear), any connection that
// is no longer multi-address or whose preferred peer is no longer in its
// dialable peer list is pruned; when nil (prior-file partial rollback), only
// connections absent from newNames are pruned. mu must be held.
func (m *Manager) applyPromotedRemotePeersLocked(newNames map[string]bool, appliedPeers map[string]string, validMultiAddrPeers map[string][]string) map[string]string {
	for name, peer := range appliedPeers {
		if !newNames[name] {
			continue
		}
		peer = strings.TrimSpace(peer)
		if peer == "" {
			delete(m.activeRemotePeers, name)
			continue
		}
		if m.activeRemotePeers == nil {
			m.activeRemotePeers = make(map[string]string)
		}
		m.activeRemotePeers[name] = peer
	}
	for name, peer := range m.activeRemotePeers {
		if !newNames[name] {
			delete(m.activeRemotePeers, name)
			continue
		}
		if validMultiAddrPeers != nil {
			valid, ok := validMultiAddrPeers[name]
			if !ok || !slices.Contains(valid, strings.TrimSpace(peer)) {
				delete(m.activeRemotePeers, name)
			}
		}
	}
	if len(m.activeRemotePeers) == 0 {
		m.activeRemotePeers = nil
	}
	return m.cloneActiveRemotePeersLocked()
}

func (m *Manager) cloneActiveRemotePeersLocked() map[string]string {
	if len(m.activeRemotePeers) == 0 {
		return nil
	}
	return maps.Clone(m.activeRemotePeers)
}

func filterPeerOverridesSubset(overrides map[string]string, keep map[string]bool) map[string]string {
	if len(overrides) == 0 || len(keep) == 0 {
		return nil
	}
	var out map[string]string
	for name, peer := range overrides {
		if keep[name] {
			if out == nil {
				out = make(map[string]string)
			}
			out[name] = peer
		}
	}
	return out
}

func filterValidMultiAddrSubset(valid map[string][]string, keep map[string]bool) map[string][]string {
	if valid == nil {
		return nil
	}
	out := make(map[string][]string, len(keep))
	for name, peers := range valid {
		if keep[name] {
			out[name] = peers
		}
	}
	return out
}
