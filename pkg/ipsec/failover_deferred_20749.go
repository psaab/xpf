package ipsec

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/termsafe"
)

type failoverWaveOutcome uint8

const (
	waveOutcomeCompleted failoverWaveOutcome = iota
	waveOutcomeUnstarted
	waveOutcomeParentCanceled
	waveOutcomeLaunchedTimedOut
)

func isInstalledChildSAState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "INSTALLED", "REKEYING":
		return true
	default:
		return false
	}
}

// summarizeActiveChildSAs returns the set of child SA names with positive
// active evidence in sas (#20753). A childless IKE SA in ESTABLISHED or
// CONNECTING state does not qualify as positive evidence for an individual
// child unless the child SA row itself is active (INSTALLED/REKEYING, or a
// distinct child row whose Name != ConnectionName is active).
func summarizeActiveChildSAs(sas []SAStatus) map[string]bool {
	if len(sas) == 0 {
		return nil
	}
	active := make(map[string]bool, len(sas))
	for _, sa := range sas {
		if sa.Name == "" {
			continue
		}
		if isInstalledChildSAState(sa.State) || (sa.Name != sa.ConnectionName && isActiveSAState(sa.State)) {
			active[sa.Name] = true
		}
	}
	return active
}

// initiateConnectionContextLaunched runs swanctl --initiate for name while
// distinguishing pre-launch context cancellation from a command that actually
// launched against charon and later hit a deadline (#20749).
func (m *Manager) initiateConnectionContextLaunched(ctx context.Context, name string, timeoutSec int) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	timeoutArg := initiateTimeout
	if timeoutSec > 0 && timeoutSec < 5 {
		timeoutArg = strconv.Itoa(timeoutSec)
	}
	m.opMu.RLock()
	if err := ctx.Err(); err != nil {
		m.opMu.RUnlock()
		return false, err
	}
	out, err := m.scContext(ctx, "--initiate", "--child", name, "--timeout", timeoutArg)
	m.opMu.RUnlock()
	if err != nil {
		if ctx.Err() == nil {
			m.recordChildInitiateFailure(name)
		}
		return true, fmt.Errorf("swanctl --initiate %s: %w: %s", name, err, termsafe.SanitizeForDisplay(string(out)))
	}
	return true, nil
}

// recordPostRotationLaunchedTimeout records that a launched failover initiate
// timed out against the wave budget while the parent context stayed live
// (#20749). Later SA observations clear these fields if the peer establishes;
// empty SA snapshots allow dwell/cooldown failover progression to the next peer.
func (t *peerFailoverTracker) recordPostRotationLaunchedTimeout(connName string, launchedAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[connName]
	if e == nil {
		return
	}
	e.sawDialFailure = true
	if !launchedAt.IsZero() && (e.unhealthySince.IsZero() || launchedAt.Before(e.unhealthySince)) {
		e.unhealthySince = launchedAt
	}
}

func (t *peerFailoverTracker) putDeferredLocked(task failoverInitTask) {
	if t.deferredInits == nil {
		t.deferredInits = make(map[string]failoverInitTask)
	}
	if prev, ok := t.deferredInits[task.child]; ok && prev.connName != task.connName {
		t.removeConnIndexLocked(prev.connName, task.child)
	}
	t.deferredInits[task.child] = task
	if t.deferredByConn == nil {
		t.deferredByConn = make(map[string]map[string]struct{})
	}
	set := t.deferredByConn[task.connName]
	if set == nil {
		set = make(map[string]struct{})
		t.deferredByConn[task.connName] = set
	}
	set[task.child] = struct{}{}
}

func (t *peerFailoverTracker) removeConnIndexLocked(connName, child string) {
	set := t.deferredByConn[connName]
	if set == nil {
		return
	}
	delete(set, child)
	if len(set) == 0 {
		delete(t.deferredByConn, connName)
	}
}

func (t *peerFailoverTracker) deleteDeferredChildLocked(child string) {
	task, ok := t.deferredInits[child]
	if !ok {
		return
	}
	delete(t.deferredInits, child)
	t.removeConnIndexLocked(task.connName, child)
}

func (t *peerFailoverTracker) clearAllDeferredLocked() {
	clear(t.deferredInits)
	clear(t.deferredByConn)
}

func (t *peerFailoverTracker) clearDeferredForConnLocked(connName string) {
	set := t.deferredByConn[connName]
	if len(set) == 0 {
		return
	}
	for child := range set {
		t.deferredVisits++
		delete(t.deferredInits, child)
	}
	delete(t.deferredByConn, connName)
}

// clearEstablishedDeferredForConnLocked clears deferred tasks for an
// established connection while preserving any unstarted immediate child whose
// own child SA is not yet active (#20753, #20792).
func (t *peerFailoverTracker) clearEstablishedDeferredForConnLocked(connName string, activeChildren map[string]bool) {
	set := t.deferredByConn[connName]
	if len(set) == 0 {
		return
	}
	for child := range set {
		t.deferredVisits++
		task, ok := t.deferredInits[child]
		if !ok || !task.isImmediate || activeChildren[child] {
			delete(t.deferredInits, child)
			delete(set, child)
		}
	}
	if len(set) == 0 {
		delete(t.deferredByConn, connName)
	}
}

func (t *peerFailoverTracker) hasDeferredForConnLocked(connName string) bool {
	return len(t.deferredByConn[connName]) > 0
}

func (t *peerFailoverTracker) pruneDeferredExceptLocked(keep map[string]bool) {
	for connName := range t.deferredByConn {
		t.deferredVisits++
		if !keep[connName] {
			t.clearDeferredForConnLocked(connName)
		}
	}
}

func (t *peerFailoverTracker) pruneDeferredExceptIDsLocked(keepIDs map[string]string) {
	for connName := range t.deferredByConn {
		t.deferredVisits++
		if _, ok := keepIDs[connName]; !ok {
			t.clearDeferredForConnLocked(connName)
		}
	}
}
