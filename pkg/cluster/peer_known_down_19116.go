package cluster

// Same-boot lone-owner peer-known-down lease (#19116).
//
// WHY THIS EXISTS. Since #19093 a restarted xpfd never imports a dead
// process's pinned rg_active. When a LONE owner (peer already down) is
// SIGKILLed and systemd restarts xpfd, the new process starts with
// peerEverSeen=false and waits out the full cold-boot never-seen grace
// (heartbeatStartupGrace = 30s) and the 30s startup sync hold before it
// can re-promote and write rg_active=1 (measured 34.5-35.1s on loss).
//
// WHAT THIS PROVES, AND WHAT IT REFUSES.
// A restarted process may shorten its active-receiver never-seen grace
// from heartbeatStartupGrace (30s) to peerKnownDownNeverSeenGrace (5s,
// floored at 2*threshold*interval) ONLY when ALL of the following hold:
//
//  1. Authoritative pre-restart lone-owner record on disk (written only
//     while this node was an active primary with !peerAlive, after
//     peerEverSeen or peerConfirmedAbsent, with session sync neither
//     connected nor fresh, no kernel-upgrade hold, and no #16016
//     election hold).
//  2. Same Linux OS boot: the record carries /proc/sys/kernel/random/boot_id
//     (localBootIncarnation). Any host reboot, power loss, or cold boot
//     produces a different boot_id and fails closed to the full 30s grace.
//  3. Same cluster identity & transport posture: cluster_id, node_id,
//     non-empty control_iface, and accepted PSK key-set digest must all
//     match the current config (loaded ONLY in UpdateConfigFromBoot, and
//     invalidated if a later commit changes control_iface or key set).
//  4. Bounded monotonic freshness: recorded using CLOCK_BOOTTIME
//     (immune to NTP/wall-clock steps AND keeps ticking across VM suspend)
//     and rejected unless 0 <= nowBoot - recordedMono <= peerKnownDownMaxAge
//     (30s), both at boot load and at heartbeat receiver start. Stale
//     evidence from a stopped daemon or a prior incident fails closed to 30s.
//  5. Active control-link listening window: the Manager-owned no-receiver
//     fallback timer stays at the full 30s neverSeenGrace. The shortened
//     grace applies ONLY to a running heartbeatReceiver after it has bound
//     the control-link UDP socket and actively listened for at least
//     peerKnownDownNeverSeenGrace (5s = 25-50 heartbeat intervals) with
//     zero admitted heartbeats and zero connected/fresh session sync.
//
// Any admitted peer heartbeat, session-sync connection, kernel-upgrade
// hold, or control-link/key change immediately invalidates the boot lease
// in memory and unlinks the on-disk record asynchronously (retrying on
// transient lock/IO errors).

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// peerKnownDownStatePath is where the same-boot lone-owner peer-down
// lease lives alongside the other /var/lib/xpf HA state files (#19116).
// Registered in stateDirPathEntries (state_dir_testing.go).
var peerKnownDownStatePath = "/var/lib/xpf/ha-peer-known-down"

const (
	// peerKnownDownNeverSeenGrace is the shortened active-receiver
	// never-seen listening floor when a valid same-boot peer-known-down
	// lease was restored at startup. Matches heartbeatRestartGrace (5s):
	// 50 intervals at the 100ms default, 25 intervals at the 200ms lab
	// cadence — long enough to hear a newly-booted peer or healed
	// partition before promoting, while cutting lone-owner restart
	// recovery well below 35s.
	peerKnownDownNeverSeenGrace = heartbeatRestartGrace

	// peerKnownDownMaxAge bounds how old the pre-restart lease may be
	// (in CLOCK_BOOTTIME nanoseconds within the same OS boot). Covers
	// the refresh cadence plus systemd restart and config apply while
	// rejecting stale records left by a daemon stopped for >30s.
	peerKnownDownMaxAge = heartbeatStartupGrace

	// peerKnownDownRefreshInterval is how often an active lone owner
	// refreshes the on-disk lease's monotonic timestamp from the
	// heartbeat sender loop.
	peerKnownDownRefreshInterval = 5 * time.Second

	// peerKnownDownRetryInterval bounds retry cadence after a failed
	// async write or unlink so a wedged/full store never spins.
	peerKnownDownRetryInterval = time.Second

	// peerKnownDownMaxFileBytes bounds boot-time file reads under m.mu.
	peerKnownDownMaxFileBytes = 4096
)

// peerKnownDownStopJoinBudget bounds how long Manager.Stop waits for an
// in-flight lease worker to exit, matching bootEpochStopJoinBudget. A var
// only so tests can exercise bounded timeout without waiting 2s.
var peerKnownDownStopJoinBudget = bootEpochStopJoinBudget

type peerKnownDownKind string

const (
	peerKnownDownKindPeerLost        peerKnownDownKind = "peer-lost"
	peerKnownDownKindConfirmedAbsent peerKnownDownKind = "peer-confirmed-absent"
)

// boottimeNanos returns CLOCK_BOOTTIME nanoseconds, falling back to
// CLOCK_MONOTONIC only if ClockGettime returns an error. Using
// CLOCK_BOOTTIME ensures VM suspend/resume advances elapsed lease age.
func boottimeNanos() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return MonotonicNanos()
	}
	return ts.Nano()
}

// Test seams for deterministic boot-time clock, boot_id, and async-write
// parking. Production never mutates these.
var (
	peerKnownDownMonoNow = boottimeNanos
	peerKnownDownBootID  = func() bootIncarnation { return localBootIncarnation() }

	peerKnownDownHookMu             sync.RWMutex
	peerKnownDownPersistHookForTest func()
)

func getPeerKnownDownPersistHook() func() {
	peerKnownDownHookMu.RLock()
	h := peerKnownDownPersistHookForTest
	peerKnownDownHookMu.RUnlock()
	return h
}

func setPeerKnownDownPersistHookForTest(fn func()) func() {
	peerKnownDownHookMu.Lock()
	orig := peerKnownDownPersistHookForTest
	peerKnownDownPersistHookForTest = fn
	peerKnownDownHookMu.Unlock()
	return func() {
		peerKnownDownHookMu.Lock()
		peerKnownDownPersistHookForTest = orig
		peerKnownDownHookMu.Unlock()
	}
}

type peerKnownDownRecord struct {
	bootID       bootIncarnation
	clusterID    int
	nodeID       int
	recordedMono int64
	controlIface string
	keyDigest    string
	kind         peerKnownDownKind
}

type peerKnownDownSnapshot struct {
	path   string
	record peerKnownDownRecord
}

type peerKnownDownWorkerHandle struct {
	done chan struct{}
}

func peerKnownDownKeyDigest(primary, additional []byte) string {
	d := controlAuthKeySetDigest(primary, additional)
	if d == "" {
		return "-"
	}
	return d
}

// shortenedNeverSeenGrace computes the active-receiver never-seen floor
// for a restarted lone owner: at least peerKnownDownNeverSeenGrace (5s)
// and at least 2 * threshold * interval (two full peer-timeout windows),
// capped at heartbeatStartupGrace (30s).
func shortenedNeverSeenGrace(threshold int, interval time.Duration) time.Duration {
	grace := peerKnownDownNeverSeenGrace
	if threshold > 0 && interval > 0 {
		if twoTimeouts := 2 * time.Duration(threshold) * interval; twoTimeouts > grace {
			grace = twoTimeouts
		}
	}
	if grace > heartbeatStartupGrace {
		grace = heartbeatStartupGrace
	}
	return grace
}

func formatPeerKnownDownRecord(rec peerKnownDownRecord) string {
	return fmt.Sprintf("v1 %s %d %d %d %s %s %s\n",
		rec.bootID.String(),
		rec.clusterID,
		rec.nodeID,
		rec.recordedMono,
		rec.controlIface,
		rec.keyDigest,
		string(rec.kind),
	)
}

func parsePeerKnownDownRecord(body string) (peerKnownDownRecord, bool) {
	fields := strings.Fields(strings.TrimSpace(body))
	if len(fields) != 8 || fields[0] != "v1" {
		return peerKnownDownRecord{}, false
	}
	if len(fields[1]) != bootIncarnationLen*2 {
		return peerKnownDownRecord{}, false
	}
	rawBoot, err := hex.DecodeString(fields[1])
	if err != nil || len(rawBoot) != bootIncarnationLen {
		return peerKnownDownRecord{}, false
	}
	var bootID bootIncarnation
	copy(bootID[:], rawBoot)
	if !bootID.known() {
		return peerKnownDownRecord{}, false
	}
	clusterID, err := strconv.Atoi(fields[2])
	if err != nil || clusterID < 0 {
		return peerKnownDownRecord{}, false
	}
	nodeID, err := strconv.Atoi(fields[3])
	if err != nil || nodeID < 0 {
		return peerKnownDownRecord{}, false
	}
	recordedMono, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || recordedMono <= 0 {
		return peerKnownDownRecord{}, false
	}
	controlIface := fields[5]
	if controlIface == "" {
		return peerKnownDownRecord{}, false
	}
	keyDigest := fields[6]
	if keyDigest == "" {
		return peerKnownDownRecord{}, false
	}
	kind := peerKnownDownKind(fields[7])
	if kind != peerKnownDownKindPeerLost && kind != peerKnownDownKindConfirmedAbsent {
		return peerKnownDownRecord{}, false
	}
	return peerKnownDownRecord{
		bootID:       bootID,
		clusterID:    clusterID,
		nodeID:       nodeID,
		recordedMono: recordedMono,
		controlIface: controlIface,
		keyDigest:    keyDigest,
		kind:         kind,
	}, true
}

// loadPeerKnownDownState reads and parses the lease file using O_NOFOLLOW
// regular-file verification and a bounded read so a symlink, FIFO, or
// oversized file can never stall UpdateConfigFromBoot under m.mu.
func loadPeerKnownDownState(path string) (rec peerKnownDownRecord, present bool, ok bool) {
	f, info, err := fsatomic.OpenRegularNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			return peerKnownDownRecord{}, false, false
		}
		return peerKnownDownRecord{}, true, false
	}
	defer f.Close()
	if info.Size() > peerKnownDownMaxFileBytes {
		return peerKnownDownRecord{}, true, false
	}
	data, err := io.ReadAll(io.LimitReader(f, peerKnownDownMaxFileBytes+1))
	if err != nil || len(data) > peerKnownDownMaxFileBytes {
		return peerKnownDownRecord{}, true, false
	}
	parsed, valid := parsePeerKnownDownRecord(string(data))
	return parsed, true, valid
}

func peerKnownDownRecordFresh(recordedMono, nowMono int64) bool {
	if recordedMono <= 0 || nowMono < recordedMono {
		return false
	}
	return time.Duration(nowMono-recordedMono) <= peerKnownDownMaxAge
}

// SetOnPeerConfirmedAbsent registers a callback fired asynchronously when
// the cold-boot never-seen grace confirms peer absence (peerConfirmedAbsent
// transitions false -> true). The daemon uses this to release its startup
// sync hold so a confirmed-absent lone owner promotes promptly instead of
// waiting for a 30s bulk-sync timer from a peer that is down (#19116).
func (m *Manager) SetOnPeerConfirmedAbsent(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onPeerConfirmedAbsent = fn
}

// PeerConfirmedAbsent reports whether the never-seen grace has confirmed
// the peer absent without hearing a heartbeat or fresh session-sync proof.
func (m *Manager) PeerConfirmedAbsent() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.peerConfirmedAbsent
}

// PeerKnownDownAtBoot reports whether this Manager restored a valid
// same-boot lone-owner peer-known-down lease at startup and has not since
// invalidated it (by hearing the peer, seeing session sync connect,
// changing control-link/key posture, or arming kernel-upgrade hold).
func (m *Manager) PeerKnownDownAtBoot() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.peerKnownDownAtBoot && !m.peerEverSeen && !m.peerAlive && !m.kernelUpgradeHold
}

// hasLocalPrimaryLocked reports whether this node currently owns at least
// one redundancy group as StatePrimary. Caller must hold m.mu.
func (m *Manager) hasLocalPrimaryLocked() bool {
	for _, rg := range m.groups {
		if rg.State == StatePrimary {
			return true
		}
	}
	return false
}

// peerSyncActiveForKnownDownLocked reports whether session sync currently
// shows any sign of a live peer (either TCP-connected or recently active
// within the sync silence window). A partial partition where UDP heartbeats
// fail while fabric TCP session sync stays connected is NOT "peer down".
// Caller must hold m.mu.
func (m *Manager) peerSyncActiveForKnownDownLocked() bool {
	ss := m.peerSync
	if ss == nil {
		return false
	}
	return ss.IsConnected() || ss.PeerRecentlyActiveWithinSilenceWindow()
}

// electionHoldLatchedReadOnly reads the already-latched #16016 election-hold
// posture without advancing or persisting unkeyed-grace state (safe after
// Manager.Stop, #19181).
func (m *Manager) electionHoldLatchedReadOnly() bool {
	return (m.unkeyedGrace.expired.Load() && !m.unkeyedGrace.keyConfigured.Load()) ||
		m.unkeyedGrace.recoveryHold.Load()
}

// peerKnownDownEligibleCoreLocked checks the lone-owner eligibility
// invariants independent of m.stopped so Manager.Stop can evaluate whether
// an existing on-disk lease may survive teardown. When readOnlyHold is true
// (Manager.Stop), it reads only latched #16016 state without mutating or
// persisting unkeyed-grace state (#19181). Caller must hold m.mu.
func (m *Manager) peerKnownDownEligibleCoreLocked(readOnlyHold bool) (peerKnownDownKind, bool) {
	if m.kernelUpgradeHold || m.controlInterface == "" {
		return "", false
	}
	if readOnlyHold {
		if m.electionHoldLatchedReadOnly() {
			return "", false
		}
	} else if m.electionHoldActiveLocked() {
		return "", false
	}
	if m.peerAlive || (!m.peerEverSeen && !m.peerConfirmedAbsent) {
		return "", false
	}
	if m.peerSyncActiveForKnownDownLocked() {
		return "", false
	}
	if !m.hasLocalPrimaryLocked() {
		return "", false
	}
	if m.peerEverSeen {
		return peerKnownDownKindPeerLost, true
	}
	return peerKnownDownKindConfirmedAbsent, true
}

// peerKnownDownEligibleLocked reports whether this node is currently an
// authoritative lone owner whose peer is known down. Caller must hold m.mu.
func (m *Manager) peerKnownDownEligibleLocked() (peerKnownDownKind, bool) {
	if m.stopped {
		return "", false
	}
	return m.peerKnownDownEligibleCoreLocked(false)
}

// reconcilePeerKnownDownAtBootLocked loads and validates the same-boot
// lone-owner peer-known-down lease once during UpdateConfigFromBoot.
// Caller must hold m.mu (write).
func (m *Manager) reconcilePeerKnownDownAtBootLocked() {
	if m.peerKnownDownBootChecked {
		m.validatePeerKnownDownConfigLocked()
		return
	}
	m.peerKnownDownBootChecked = true

	rec, present, ok := loadPeerKnownDownState(peerKnownDownStatePath)
	if !present {
		return
	}

	localBoot := peerKnownDownBootID()
	nowMono := peerKnownDownMonoNow()
	wantDigest := peerKnownDownKeyDigest(m.controlAuthKey, m.controlAuthKeyAlt)

	valid := ok &&
		localBoot.known() &&
		rec.bootID == localBoot &&
		rec.clusterID == m.clusterID &&
		rec.nodeID == m.nodeID &&
		m.controlInterface != "" &&
		rec.controlIface == m.controlInterface &&
		rec.keyDigest == wantDigest &&
		peerKnownDownRecordFresh(rec.recordedMono, nowMono) &&
		!m.kernelUpgradeHold &&
		!m.electionHoldActiveLocked() &&
		!m.peerEverSeen &&
		!m.peerAlive

	if !valid {
		m.peerKnownDownAtBoot = false
		m.peerKnownDownOnDisk = false
		m.requestPeerKnownDownClear(peerKnownDownStatePath)
		return
	}

	m.peerKnownDownOnDisk = true
	m.peerKnownDownAtBoot = true
	m.peerKnownDownBootKind = rec.kind
	m.peerKnownDownBootRecordedMono = rec.recordedMono
	m.peerKnownDownBootIface = rec.controlIface
	m.peerKnownDownBootKeyDigest = rec.keyDigest

	slog.Info("cluster: loaded same-boot peer-known-down lease; shortening active-receiver never-seen grace (#19116)",
		"kind", rec.kind,
		"lease_age", time.Duration(nowMono-rec.recordedMono).Truncate(time.Millisecond),
		"control_iface", rec.controlIface,
		"grace", peerKnownDownNeverSeenGrace)
}

// validatePeerKnownDownConfigLocked drops a boot-restored or persisted
// lease if a later config commit changes control-link/key posture or arms
// a hold, immediately unlinking any stale on-disk record so a quick
// rollback cannot revive it. Caller must hold m.mu (write).
func (m *Manager) validatePeerKnownDownConfigLocked() {
	wantDigest := peerKnownDownKeyDigest(m.controlAuthKey, m.controlAuthKeyAlt)
	bootMismatch := m.peerKnownDownAtBoot && (m.controlInterface == "" ||
		m.controlInterface != m.peerKnownDownBootIface ||
		wantDigest != m.peerKnownDownBootKeyDigest)
	writtenMismatch := m.peerKnownDownOnDisk && m.peerKnownDownLastWriteIface != "" && (m.controlInterface == "" ||
		m.controlInterface != m.peerKnownDownLastWriteIface ||
		wantDigest != m.peerKnownDownLastWriteKeyDigest)
	if bootMismatch || writtenMismatch || m.controlInterface == "" || m.kernelUpgradeHold || m.electionHoldActiveLocked() {
		m.invalidatePeerKnownDownLocked()
	}
}

// invalidatePeerKnownDownLocked clears any boot-restored lease and unlinks
// the on-disk record if present. Called whenever the peer is heard, sync
// connects, kernel-upgrade hold is armed, or control-link/PSK posture
// changes. Caller must hold m.mu (write).
func (m *Manager) invalidatePeerKnownDownLocked() {
	m.peerKnownDownAtBoot = false
	m.peerKnownDownBootKind = ""
	m.peerKnownDownBootRecordedMono = 0
	m.peerKnownDownBootIface = ""
	m.peerKnownDownBootKeyDigest = ""
	if m.peerKnownDownOnDisk {
		m.peerKnownDownOnDisk = false
		m.peerKnownDownLastWriteMono = 0
		m.peerKnownDownLastWriteKind = ""
		m.peerKnownDownLastWriteIface = ""
		m.peerKnownDownLastWriteKeyDigest = ""
		m.requestPeerKnownDownClear(peerKnownDownStatePath)
	}
}

// neverSeenGraceForReceiver returns the never-seen floor for a running
// heartbeatReceiver. Cold boots, reboots, stale leases, changed configs,
// and any connected/fresh session-sync proof always get the full
// heartbeatStartupGrace (30s). Only a validated same-boot lone-owner
// restart whose receiver started while the lease was still fresh gets
// shortenedNeverSeenGrace.
func (m *Manager) neverSeenGraceForReceiver(threshold int, interval time.Duration, startedAtMono int64) time.Duration {
	if m == nil {
		return heartbeatStartupGrace
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.peerKnownDownAtBoot || m.stopped || m.peerEverSeen || m.peerAlive || m.kernelUpgradeHold {
		return heartbeatStartupGrace
	}
	if m.electionHoldActiveLocked() {
		return heartbeatStartupGrace
	}
	if m.controlInterface == "" || m.controlInterface != m.peerKnownDownBootIface {
		return heartbeatStartupGrace
	}
	if peerKnownDownKeyDigest(m.controlAuthKey, m.controlAuthKeyAlt) != m.peerKnownDownBootKeyDigest {
		return heartbeatStartupGrace
	}
	if m.peerSyncActiveForKnownDownLocked() {
		return heartbeatStartupGrace
	}
	refMono := startedAtMono
	if refMono == 0 {
		refMono = peerKnownDownMonoNow()
	}
	if !peerKnownDownRecordFresh(m.peerKnownDownBootRecordedMono, refMono) {
		return heartbeatStartupGrace
	}
	return shortenedNeverSeenGrace(threshold, interval)
}

func (m *Manager) isPeerKnownDownClearPending() bool {
	m.peerKnownDownWorkMu.Lock()
	pending := m.peerKnownDownClearPending
	m.peerKnownDownWorkMu.Unlock()
	return pending
}

// maybeSyncPeerKnownDownLocked queues an async write/refresh when this node
// is an eligible lone owner, or an async clear when it is no longer
// eligible and a record is on disk (or a prior clear failed and needs
// retry). Caller must hold m.mu (write).
func (m *Manager) maybeSyncPeerKnownDownLocked(force bool) {
	kind, eligible := m.peerKnownDownEligibleLocked()
	if !eligible {
		if m.peerKnownDownOnDisk && !m.peerKnownDownAtBoot {
			m.peerKnownDownOnDisk = false
			m.peerKnownDownLastWriteMono = 0
			m.peerKnownDownLastWriteKind = ""
			m.peerKnownDownLastWriteIface = ""
			m.peerKnownDownLastWriteKeyDigest = ""
			m.requestPeerKnownDownClear(peerKnownDownStatePath)
			return
		}
		if m.isPeerKnownDownClearPending() {
			nowMono := peerKnownDownMonoNow()
			m.peerKnownDownWorkMu.Lock()
			retryDue := force || m.peerKnownDownLastClearMono == 0 ||
				nowMono < m.peerKnownDownLastClearMono ||
				time.Duration(nowMono-m.peerKnownDownLastClearMono) >= peerKnownDownRetryInterval
			m.peerKnownDownWorkMu.Unlock()
			if retryDue {
				m.requestPeerKnownDownClear(peerKnownDownStatePath)
			}
		}
		return
	}
	localBoot := peerKnownDownBootID()
	if !localBoot.known() {
		return
	}
	nowMono := peerKnownDownMonoNow()
	if nowMono <= 0 {
		return
	}
	digest := peerKnownDownKeyDigest(m.controlAuthKey, m.controlAuthKeyAlt)
	metadataChanged := kind != m.peerKnownDownLastWriteKind ||
		m.controlInterface != m.peerKnownDownLastWriteIface ||
		digest != m.peerKnownDownLastWriteKeyDigest

	if !force && !metadataChanged && m.peerKnownDownLastWriteMono != 0 {
		gap := peerKnownDownRefreshInterval
		m.peerKnownDownWorkMu.Lock()
		lastOK := m.peerKnownDownLastWriteOK
		m.peerKnownDownWorkMu.Unlock()
		if !lastOK {
			gap = peerKnownDownRetryInterval
		}
		if nowMono >= m.peerKnownDownLastWriteMono && time.Duration(nowMono-m.peerKnownDownLastWriteMono) < gap {
			return
		}
	}

	snap := peerKnownDownSnapshot{
		path: peerKnownDownStatePath,
		record: peerKnownDownRecord{
			bootID:       localBoot,
			clusterID:    m.clusterID,
			nodeID:       m.nodeID,
			recordedMono: nowMono,
			controlIface: m.controlInterface,
			keyDigest:    digest,
			kind:         kind,
		},
	}
	m.peerKnownDownOnDisk = true
	m.peerKnownDownLastWriteMono = nowMono
	m.peerKnownDownLastWriteKind = kind
	m.peerKnownDownLastWriteIface = m.controlInterface
	m.peerKnownDownLastWriteKeyDigest = digest
	m.requestPeerKnownDownWrite(snap)
}

// maybeRefreshPeerKnownDownState is called from heartbeatSender.run on
// each tick. Fast-paths out under RLock in the normal peer-alive state
// with zero allocations and zero I/O.
func (m *Manager) maybeRefreshPeerKnownDownState() {
	if m == nil {
		return
	}
	m.mu.RLock()
	needCheck := !m.stopped && (!m.peerAlive || m.peerKnownDownOnDisk)
	m.mu.RUnlock()
	if !needCheck && !m.isPeerKnownDownClearPending() {
		return
	}
	m.mu.Lock()
	m.maybeSyncPeerKnownDownLocked(false)
	m.mu.Unlock()
}

// finalizePeerKnownDownStop runs during Manager.Stop AFTER heartbeat
// sender and receiver goroutines have exited: if this node is no longer an
// eligible lone owner and a lease may remain on disk (or a prior clear
// failed), enqueue one final clear before refusing new workers and joining
// up to peerKnownDownStopJoinBudget.
func (m *Manager) finalizePeerKnownDownStop() {
	m.mu.Lock()
	if m.peerKnownDownOnDisk || m.isPeerKnownDownClearPending() {
		_, eligible := m.peerKnownDownEligibleCoreLocked(true)
		if !eligible {
			m.peerKnownDownOnDisk = false
			m.peerKnownDownLastWriteMono = 0
			m.requestPeerKnownDownClear(peerKnownDownStatePath)
		}
	}
	m.mu.Unlock()

	m.peerKnownDownWorkMu.Lock()
	m.peerKnownDownStopped = true
	m.peerKnownDownWorkMu.Unlock()

	if !m.joinPeerKnownDownPersist(peerKnownDownStopJoinBudget) {
		slog.Warn("cluster: peer-known-down lease persist still in flight after teardown; "+
			"proceeding without it (#19116)", "waited", peerKnownDownStopJoinBudget)
	}
}

func (m *Manager) requestPeerKnownDownWrite(snap peerKnownDownSnapshot) {
	m.peerKnownDownWorkMu.Lock()
	if m.peerKnownDownStopped {
		m.peerKnownDownWorkMu.Unlock()
		return
	}
	m.peerKnownDownGen++
	m.peerKnownDownWantWrite = true
	m.peerKnownDownWantClear = false
	m.peerKnownDownClearPending = false
	m.peerKnownDownPendingSnap = snap
	if m.peerKnownDownWorker != nil {
		m.peerKnownDownWorkMu.Unlock()
		return
	}
	h := &peerKnownDownWorkerHandle{done: make(chan struct{})}
	m.peerKnownDownWorker = h
	m.peerKnownDownWorkMu.Unlock()
	go m.peerKnownDownPersistWorker(h)
}

func (m *Manager) requestPeerKnownDownClear(path string) {
	m.peerKnownDownWorkMu.Lock()
	if m.peerKnownDownStopped {
		m.peerKnownDownWorkMu.Unlock()
		return
	}
	m.peerKnownDownGen++
	m.peerKnownDownWantWrite = false
	m.peerKnownDownWantClear = true
	m.peerKnownDownClearPending = true
	m.peerKnownDownPendingSnap = peerKnownDownSnapshot{path: path}
	if m.peerKnownDownWorker != nil {
		m.peerKnownDownWorkMu.Unlock()
		return
	}
	h := &peerKnownDownWorkerHandle{done: make(chan struct{})}
	m.peerKnownDownWorker = h
	m.peerKnownDownWorkMu.Unlock()
	go m.peerKnownDownPersistWorker(h)
}

func (m *Manager) peerKnownDownPersistWorker(h *peerKnownDownWorkerHandle) {
	defer func() {
		m.peerKnownDownWorkMu.Lock()
		if m.peerKnownDownWorker == h {
			m.peerKnownDownWorker = nil
		}
		m.peerKnownDownWorkMu.Unlock()
		close(h.done)
	}()

	for {
		m.peerKnownDownWorkMu.Lock()
		wantClear := m.peerKnownDownWantClear
		wantWrite := m.peerKnownDownWantWrite
		gen := m.peerKnownDownGen
		snap := m.peerKnownDownPendingSnap
		if !wantClear && !wantWrite {
			// Clear worker pointer inside the SAME critical section as the
			// empty-queue check so a concurrent requester can never observe a
			// non-nil exiting worker and lose its wakeup.
			if m.peerKnownDownWorker == h {
				m.peerKnownDownWorker = nil
			}
			m.peerKnownDownWorkMu.Unlock()
			return
		}
		m.peerKnownDownWantClear = false
		m.peerKnownDownWantWrite = false
		m.peerKnownDownWorkMu.Unlock()

		if hook := getPeerKnownDownPersistHook(); hook != nil {
			hook()
		}
		if wantClear {
			cleared := clearPeerKnownDownState(snap.path)
			nowMono := peerKnownDownMonoNow()
			m.peerKnownDownWorkMu.Lock()
			if m.peerKnownDownGen == gen {
				if cleared {
					m.peerKnownDownClearPending = false
				} else {
					m.peerKnownDownClearPending = true
					m.peerKnownDownLastClearMono = nowMono
				}
			}
			m.peerKnownDownWorkMu.Unlock()
			continue
		}
		isCurrent := func() bool {
			m.peerKnownDownWorkMu.Lock()
			current := m.peerKnownDownGen == gen && !m.peerKnownDownWantClear
			m.peerKnownDownWorkMu.Unlock()
			return current
		}
		ok := persistPeerKnownDownState(snap, isCurrent)
		m.peerKnownDownWorkMu.Lock()
		if m.peerKnownDownGen == gen {
			m.peerKnownDownLastWriteOK = ok
		}
		m.peerKnownDownWorkMu.Unlock()
	}
}

func persistPeerKnownDownState(snap peerKnownDownSnapshot, isCurrent func() bool) bool {
	if snap.path == "" || !snap.record.bootID.known() || snap.record.recordedMono <= 0 {
		return false
	}
	if isCurrent != nil && !isCurrent() {
		return false
	}
	// Ensure parent directory exists BEFORE acquiring the sidecar lock file
	// inside it, otherwise OpenFile(path+".lock") fails with ENOENT.
	if err := fsatomic.MkdirAllDurable(filepath.Dir(snap.path), 0o755); err != nil {
		slog.Warn("cluster: peer-known-down state dir create failed (#19116)",
			"path", snap.path, "err", err)
		return false
	}
	written := false
	withEpochFileLock(snap.path, func() {
		if isCurrent != nil && !isCurrent() {
			return
		}
		if existing, present, ok := loadPeerKnownDownState(snap.path); present && ok &&
			existing.bootID == snap.record.bootID &&
			existing.clusterID == snap.record.clusterID &&
			existing.nodeID == snap.record.nodeID &&
			(existing.recordedMono > snap.record.recordedMono || existing == snap.record) {
			written = true
			return
		}
		body := formatPeerKnownDownRecord(snap.record)
		if err := fsatomic.WriteFileDurable(snap.path, []byte(body), 0o600); err != nil {
			var postRename *fsatomic.PostRenameSyncError
			if errors.As(err, &postRename) {
				written = true
				return
			}
			slog.Warn("cluster: peer-known-down state persist failed (#19116)",
				"path", snap.path, "err", err)
			return
		}
		written = true
	})
	return written
}

func clearPeerKnownDownState(path string) bool {
	if path == "" {
		return true
	}
	cleared := false
	withEpochFileLock(path, func() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			slog.Warn("cluster: peer-known-down state clear failed (#19116)",
				"path", path, "err", err)
			return
		}
		cleared = true
	})
	return cleared
}

// joinPeerKnownDownPersist waits up to budget for any in-flight
// peer-known-down persist worker to exit. Zero-cost when none is running,
// and never spawns a waiter goroutine.
func (m *Manager) joinPeerKnownDownPersist(budget time.Duration) bool {
	m.peerKnownDownWorkMu.Lock()
	h := m.peerKnownDownWorker
	m.peerKnownDownWorkMu.Unlock()
	if h == nil {
		return true
	}
	select {
	case <-h.done:
		return true
	default:
	}
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-h.done:
		return true
	case <-timer.C:
		return false
	}
}

// setPeerKnownDownStatePathForTesting redirects the same-boot
// peer-known-down lease file (#19116) to path and returns a restore
// function. Package-internal test helper; external packages use
// SetStateDirForTesting.
func setPeerKnownDownStatePathForTesting(path string) func() {
	orig := peerKnownDownStatePath
	peerKnownDownStatePath = path
	return func() { peerKnownDownStatePath = orig }
}
