package daemon

import (
	"log/slog"
	"time"
)

const (
	pcpHASyncRefreshMinInterval  = 1 * time.Second
	pcpHASyncRefreshRetryInitial = 250 * time.Millisecond
	pcpHASyncRefreshRetryMax     = 10 * time.Second
	pcpHASyncPeerReqMinInterval  = 500 * time.Millisecond
)

// pcpStandbyRefreshState tracks standby-initiated authoritative PCP snapshot
// refresh requests and primary-side peer-request rate-limiting/coalescing
// (#20628). Protected exclusively by pcpHASyncState.mu (leaf lock).
type pcpStandbyRefreshState struct {
	needed      bool
	gen         uint64
	attempts    int
	lastSentAt  time.Time
	nextAt      time.Time
	minInterval time.Duration // 0 => pcpHASyncRefreshMinInterval
	retryBase   time.Duration // 0 => pcpHASyncRefreshRetryInitial
	retryMax    time.Duration // 0 => pcpHASyncRefreshRetryMax

	peerReqPending     bool
	peerReqSeq         uint64
	peerReqLastPushAt  time.Time
	peerReqMinInterval time.Duration // 0 => pcpHASyncPeerReqMinInterval
	censusKeyCap       int           // 0 => maxPCPLeaseCensusKeys
}

func (s *pcpStandbyRefreshState) censusKeyLimit() int {
	if s.censusKeyCap > 0 {
		return s.censusKeyCap
	}
	return maxPCPLeaseCensusKeys
}

func (s *pcpStandbyRefreshState) refreshMinInterval() time.Duration {
	if s.minInterval > 0 {
		return s.minInterval
	}
	return pcpHASyncRefreshMinInterval
}

func (s *pcpStandbyRefreshState) refreshRetryBase() time.Duration {
	if s.retryBase > 0 {
		return s.retryBase
	}
	return pcpHASyncRefreshRetryInitial
}

func (s *pcpStandbyRefreshState) refreshRetryMax() time.Duration {
	if s.retryMax > 0 {
		return s.retryMax
	}
	return pcpHASyncRefreshRetryMax
}

func (s *pcpStandbyRefreshState) effectivePeerReqMinInterval() time.Duration {
	if s.peerReqMinInterval > 0 {
		return s.peerReqMinInterval
	}
	return pcpHASyncPeerReqMinInterval
}

func pcpRefreshBackoff(base, maxD time.Duration, attempts int) time.Duration {
	if base <= 0 {
		base = pcpHASyncRefreshRetryInitial
	}
	if maxD < base {
		maxD = base
	}
	if attempts < 0 {
		attempts = 0
	}
	if attempts > 10 {
		attempts = 10
	}
	delay := base << attempts
	if delay <= 0 || delay > maxD {
		return maxD
	}
	return delay
}

func resetPCPLeaseTimer(timer *time.Timer, ch *<-chan time.Time, delay time.Duration) *time.Timer {
	if delay <= 0 {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		*ch = nil
		return timer
	}
	if timer == nil {
		timer = time.NewTimer(delay)
		*ch = timer.C
		return timer
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(delay)
	*ch = timer.C
	return timer
}

func (d *Daemon) wirePCPBackendHAHooks(b *daemonPCPBackend) {
	if d == nil || b == nil {
		return
	}
	b.genMu.Lock()
	b.canAnnounceFn = func() bool { return !d.pcpLeaseSyncIsPureStandby() }
	b.onHelperResetFn = func(newGen uint64) {
		if !d.pcpLeaseSyncIsPureStandby() {
			d.nudgePCPLeaseSync()
			return
		}
		d.onStandbyPCPHelperReset(newGen)
	}
	b.onHelperAvailableFn = func(newGen uint64) {
		if d.pcpLeaseSyncIsPureStandby() {
			d.onStandbyPCPHelperAvailable(newGen)
		}
	}
	b.genMu.Unlock()
}

func (d *Daemon) reconcilePCPHelperGenerationAt(now time.Time) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	backend := d.pcpBackend
	d.pcpMu.Unlock()
	if backend != nil {
		backend.reconcileHelperGeneration(srv, now)
	}
}

// onStandbyPCPHelperReset records that a pure standby's userspace helper
// restarted or exited (discarding helper-side pinned PCP leases and resetting
// local epoch to 0) and wakes the async HA worker to request an authoritative
// snapshot from the primary once the helper is available (#20628).
func (d *Daemon) onStandbyPCPHelperReset(newGen uint64) {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	d.pcpHASync.mu.Lock()
	d.pcpHASync.chunkCensus = nil
	d.pcpHASync.refresh.needed = true
	d.pcpHASync.refresh.gen++
	d.pcpHASync.refresh.attempts = 0
	d.pcpHASync.refresh.nextAt = time.Time{}
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	slog.Info("pcp: standby helper state lost; scheduling authoritative peer snapshot refresh",
		"new_gen", newGen)
	if running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

// onStandbyPCPHelperAvailable wakes a pending standby refresh immediately when
// the local userspace helper transitions from departed (gen 0) to running
// (gen > 0) (#20628).
func (d *Daemon) onStandbyPCPHelperAvailable(newGen uint64) {
	if d == nil || d.pcpShuttingDown.Load() || newGen == 0 {
		return
	}
	d.pcpHASync.mu.Lock()
	needed := d.pcpHASync.refresh.needed
	if needed {
		d.pcpHASync.refresh.attempts = 0
		d.pcpHASync.refresh.nextAt = time.Time{}
	}
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	if needed && running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

// nudgeStandbyPCPLeaseRefresh re-drives a pending standby snapshot refresh
// after SessionSync connect or peer capability learning (#20628). It is a
// fast no-op when no refresh is pending or this node is not pure standby.
func (d *Daemon) nudgeStandbyPCPLeaseRefresh() {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncIsPureStandby() {
		return
	}
	d.pcpHASync.mu.Lock()
	needed := d.pcpHASync.refresh.needed
	if needed {
		d.pcpHASync.refresh.attempts = 0
		d.pcpHASync.refresh.nextAt = time.Time{}
	}
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	if needed && running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) clearStandbyPCPLeaseRefreshOnPromotion() {
	if d == nil {
		return
	}
	d.pcpHASync.mu.Lock()
	wasNeeded := d.pcpHASync.refresh.needed
	d.pcpHASync.refresh.needed = false
	d.pcpHASync.refresh.attempts = 0
	d.pcpHASync.refresh.nextAt = time.Time{}
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	if wasNeeded && running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) currentPCPStandbyRefreshGen() uint64 {
	if d == nil {
		return 0
	}
	d.pcpHASync.mu.Lock()
	gen := d.pcpHASync.refresh.gen
	d.pcpHASync.mu.Unlock()
	return gen
}

func (d *Daemon) markStandbyPCPLeaseRefreshNeeded(reason string) {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncIsPureStandby() {
		return
	}
	d.pcpHASync.mu.Lock()
	wasNeeded := d.pcpHASync.refresh.needed
	d.pcpHASync.refresh.needed = true
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	if !wasNeeded {
		slog.Info("pcp: standby lease import unavailable; scheduling authoritative peer snapshot refresh",
			"reason", reason)
	}
	if running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) completeStandbyPCPLeaseRefresh(startRefreshGen uint64) {
	if d == nil {
		return
	}
	d.pcpHASync.mu.Lock()
	cleared := false
	if d.pcpHASync.refresh.needed && d.pcpHASync.refresh.gen == startRefreshGen {
		d.pcpHASync.refresh.needed = false
		d.pcpHASync.refresh.attempts = 0
		d.pcpHASync.refresh.nextAt = time.Time{}
		cleared = true
	}
	running := d.pcpHASync.running
	refreshCh := d.pcpHASync.refreshCh
	d.pcpHASync.mu.Unlock()
	if cleared && running && refreshCh != nil {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) pcpStandbyHelperReady() bool {
	if d == nil {
		return false
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	backend := d.pcpBackend
	d.pcpMu.Unlock()
	if srv == nil {
		return false
	}
	if backend == nil {
		return true
	}
	dp := backend.dpClientFn()
	if dp == nil {
		return false
	}
	if genClient, ok := dp.(pcpGenerationClient); ok {
		gen := genClient.HelperGeneration()
		if backend.trackedHelperGen.Load() != gen {
			backend.reconcileHelperGeneration(srv, d.pcpHASyncNow())
		}
		if backend.trackedHelperGen.Load() == 0 {
			return false
		}
	}
	return true
}

// maybeSendStandbyPCPLeaseRefresh evaluates whether a pure standby should
// transmit a rate-limited PCPLeaseSyncSnapshotRequest now or sleep until the
// returned retry/cooldown delay (#20628). A zero return stops the retry timer.
func (d *Daemon) maybeSendStandbyPCPLeaseRefresh() time.Duration {
	if d == nil || d.pcpShuttingDown.Load() {
		return 0
	}
	if !d.pcpLeaseSyncIsPureStandby() {
		d.pcpHASync.mu.Lock()
		d.pcpHASync.refresh.needed = false
		d.pcpHASync.refresh.attempts = 0
		d.pcpHASync.refresh.nextAt = time.Time{}
		d.pcpHASync.mu.Unlock()
		return 0
	}
	d.pcpHASync.mu.Lock()
	needed := d.pcpHASync.refresh.needed
	d.pcpHASync.mu.Unlock()
	if !needed {
		return 0
	}
	ss := d.getSessionSync()
	if ss == nil || !ss.PCPLeaseSyncCapable() || !ss.PCPLeaseSnapshotRequestCapable() {
		// Rolling-upgrade legacy peer or not yet learned/connected: withhold
		// without spinning; OnPeerCapabilitiesChanged / OnPeerConnected wakes
		// refreshCh if and when the peer becomes capable.
		return 0
	}
	if !d.pcpStandbyHelperReady() {
		now := d.pcpHASyncNow()
		d.pcpHASync.mu.Lock()
		if !d.pcpHASync.refresh.needed {
			d.pcpHASync.mu.Unlock()
			return 0
		}
		delay := pcpRefreshBackoff(d.pcpHASync.refresh.refreshRetryBase(), d.pcpHASync.refresh.refreshRetryMax(), d.pcpHASync.refresh.attempts)
		d.pcpHASync.refresh.attempts++
		d.pcpHASync.refresh.nextAt = now.Add(delay)
		d.pcpHASync.mu.Unlock()
		return delay
	}

	now := d.pcpHASyncNow()
	d.pcpHASync.mu.Lock()
	if !d.pcpHASync.refresh.needed {
		d.pcpHASync.mu.Unlock()
		return 0
	}
	minInterval := d.pcpHASync.refresh.refreshMinInterval()
	var earliest time.Time
	if !d.pcpHASync.refresh.lastSentAt.IsZero() {
		earliest = d.pcpHASync.refresh.lastSentAt.Add(minInterval)
	}
	if !d.pcpHASync.refresh.nextAt.IsZero() && d.pcpHASync.refresh.nextAt.After(earliest) {
		earliest = d.pcpHASync.refresh.nextAt
	}
	if !earliest.IsZero() && now.Before(earliest) {
		wait := earliest.Sub(now)
		d.pcpHASync.mu.Unlock()
		return wait
	}
	d.pcpHASync.mu.Unlock()

	sent := ss.QueuePCPLeaseSnapshotRequest()

	now = d.pcpHASyncNow()
	d.pcpHASync.mu.Lock()
	if !d.pcpHASync.refresh.needed {
		d.pcpHASync.mu.Unlock()
		return 0
	}
	minInterval = d.pcpHASync.refresh.refreshMinInterval()
	delay := pcpRefreshBackoff(d.pcpHASync.refresh.refreshRetryBase(), d.pcpHASync.refresh.refreshRetryMax(), d.pcpHASync.refresh.attempts)
	if sent {
		d.pcpHASync.refresh.lastSentAt = now
		if delay < minInterval {
			delay = minInterval
		}
	}
	d.pcpHASync.refresh.attempts++
	d.pcpHASync.refresh.nextAt = now.Add(delay)
	d.pcpHASync.mu.Unlock()
	return delay
}

// handlePeerPCPLeaseSnapshotRequest records an inbound peer-directed
// PCPLeaseSyncSnapshotRequest on an active primary without blocking
// SessionSync.receiveLoop (#20628). Pure standbys ignore snapshot requests so
// they never emit empty standby inventories.
func (d *Daemon) handlePeerPCPLeaseSnapshotRequest() {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		return
	}
	d.pcpHASync.mu.Lock()
	d.pcpHASync.refresh.peerReqPending = true
	d.pcpHASync.refresh.peerReqSeq++
	running := d.pcpHASync.running
	peerReqCh := d.pcpHASync.peerReqCh
	d.pcpHASync.mu.Unlock()
	if running && peerReqCh != nil {
		select {
		case peerReqCh <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) currentPCPPeerReqSeq() uint64 {
	if d == nil {
		return 0
	}
	d.pcpHASync.mu.Lock()
	seq := d.pcpHASync.refresh.peerReqSeq
	d.pcpHASync.mu.Unlock()
	return seq
}

func (d *Daemon) notePCPLeaseSnapshotPushed(now time.Time, startPeerReqSeq uint64) {
	if d == nil {
		return
	}
	d.pcpHASync.mu.Lock()
	d.pcpHASync.refresh.peerReqLastPushAt = now
	if d.pcpHASync.refresh.peerReqSeq == startPeerReqSeq {
		d.pcpHASync.refresh.peerReqPending = false
	}
	d.pcpHASync.mu.Unlock()
}

// maybeServePeerPCPLeaseSnapshotRequest pushes a coalesced, rate-limited
// authoritative PCP snapshot in reply to standby PCPLeaseSyncSnapshotRequest
// frames (#20628). Returns the remaining cooldown when deferred, or 0 when
// satisfied or gated off.
func (d *Daemon) maybeServePeerPCPLeaseSnapshotRequest(outCh <-chan queuedPCPSyncEvent) time.Duration {
	if d == nil || d.pcpShuttingDown.Load() || !d.pcpLeaseSyncOutboundGateOpen() {
		d.pcpHASync.mu.Lock()
		d.pcpHASync.refresh.peerReqPending = false
		d.pcpHASync.mu.Unlock()
		return 0
	}
	now := d.pcpHASyncNow()
	d.pcpHASync.mu.Lock()
	if !d.pcpHASync.refresh.peerReqPending {
		d.pcpHASync.mu.Unlock()
		return 0
	}
	minInterval := d.pcpHASync.refresh.effectivePeerReqMinInterval()
	if !d.pcpHASync.refresh.peerReqLastPushAt.IsZero() {
		earliest := d.pcpHASync.refresh.peerReqLastPushAt.Add(minInterval)
		if now.Before(earliest) {
			wait := earliest.Sub(now)
			d.pcpHASync.mu.Unlock()
			return wait
		}
	}
	d.pcpHASync.mu.Unlock()

	for {
		select {
		case <-outCh:
		default:
			goto pushPeerReq
		}
	}
pushPeerReq:
	d.takePCPLeaseResyncFlag()
	if !d.pushPCPLeaseSnapshot() {
		d.pcpHASync.mu.Lock()
		d.pcpHASync.refresh.peerReqPending = false
		d.pcpHASync.mu.Unlock()
		return 0
	}

	// If another request arrived mid-export, arm the cooldown timer so it is
	// served cleanly without being dropped.
	now = d.pcpHASyncNow()
	d.pcpHASync.mu.Lock()
	if !d.pcpHASync.refresh.peerReqPending {
		d.pcpHASync.mu.Unlock()
		return 0
	}
	minInterval = d.pcpHASync.refresh.effectivePeerReqMinInterval()
	earliest := d.pcpHASync.refresh.peerReqLastPushAt.Add(minInterval)
	if now.Before(earliest) {
		wait := earliest.Sub(now)
		d.pcpHASync.mu.Unlock()
		return wait
	}
	d.pcpHASync.mu.Unlock()
	return minInterval
}
