package cluster

import (
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// UpdateConfig synchronizes redundancy group definitions from a local config
// commit. Only this local path may clear or re-arm unkeyed grace state.
func (m *Manager) UpdateConfig(cfg *config.ClusterConfig) {
	m.updateConfig(cfg, clusterConfigUpdateLocal)
}

// UpdateConfigFromPeer applies a peer-synchronized config without allowing
// transport data to create, move, or delete the local grace anchor.
func (m *Manager) UpdateConfigFromPeer(cfg *config.ClusterConfig) {
	m.updateConfig(cfg, clusterConfigUpdatePeer)
}

// UpdateConfigFromBoot restores local runtime state without treating the
// persisted config as a new operator key commit.
func (m *Manager) UpdateConfigFromBoot(cfg *config.ClusterConfig) {
	m.updateConfig(cfg, clusterConfigUpdateBoot)
}

type clusterConfigUpdateSource uint8

const (
	clusterConfigUpdateLocal clusterConfigUpdateSource = iota
	clusterConfigUpdatePeer
	clusterConfigUpdateBoot
)

func (m *Manager) updateConfig(cfg *config.ClusterConfig, source clusterConfigUpdateSource) {
	if cfg == nil {
		return
	}
	// #17132: after releasing m.mu below, run one immediate dampened poll
	// so the new monitor set is reflected within this apply. PollNow must
	// not run under m.mu: poll -> SetMonitorWeight takes m.mu (lock order
	// m.mu -> mon.mu, #4828/#6550).
	defer func() {
		if mon := m.Monitor(); mon != nil {
			mon.PollNow()
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()

	seen := make(map[int]bool)
	for _, rg := range cfg.RedundancyGroups {
		seen[rg.ID] = true
		existing, ok := m.groups[rg.ID]
		if !ok {
			pri := clampNodePriority(rg.ID, rg.NodePriorities[m.nodeID])
			initialWeight := maxRedundancyGroupWeight
			var initialMonitorFails []string
			if cfg.ControlInterface != "" {
				initialWeight = rgWeightFromDebt(DataplaneArmMonitorCost)
				initialMonitorFails = []string{DataplaneArmMonitorIface}
			}
			m.mastershipGen++
			existing = &RedundancyGroupState{
				GroupID:       rg.ID,
				LocalPriority: pri,
				Weight:        initialWeight,
				State:         StateSecondary,
				mastershipGen: m.mastershipGen,
				Preempt:       rg.Preempt,
				MonitorFails:  initialMonitorFails,
			}
			m.groups[rg.ID] = existing
			if cfg.ControlInterface != "" {
				m.monitorWeights[monitorKey{rgID: rg.ID, iface: DataplaneArmMonitorIface}] =
					DataplaneArmMonitorCost
				slog.Info("cluster: new redundancy group",
					"rg", rg.ID, "priority", pri, "preempt", rg.Preempt,
					"weight", existing.Weight, "reason", "dataplane XDP attachment not yet proven")
			} else {
				slog.Info("cluster: new redundancy group",
					"rg", rg.ID, "priority", pri, "preempt", rg.Preempt)
			}
		} else {
			existing.LocalPriority = clampNodePriority(rg.ID, rg.NodePriorities[m.nodeID])
			existing.Preempt = rg.Preempt
		}
	}

	// Remove groups no longer in config and their monitor weights.
	for id, rg := range m.groups {
		if !seen[id] {
			// Stop the armed takeover-hold timer before dropping the group
			// so its AfterFunc closure cannot fire an election against
			// removed state (#5245). Mirrors the readiness.go not-ready
			// clear site and Stop(): stop + nil the field under m.mu (held
			// here). AfterFunc's Stop() does not block on an in-flight
			// callback; if a fired callback is already parked on m.mu it
			// runs after we unlock, but the readiness.go closure's
			// staleness guard makes it a no-op once the group is gone.
			if rg.holdTimer != nil {
				rg.holdTimer.Stop()
				rg.holdTimer = nil
			}
			// #7161: the degraded fallback is torn down with the hold timer —
			// both pin the Manager until they fire.
			if rg.degradedTimer != nil {
				rg.degradedTimer.Stop()
				rg.degradedTimer = nil
			}
			for k := range m.monitorWeights {
				if k.rgID == id {
					delete(m.monitorWeights, k)
				}
			}
			// #8435: the FOURTH same-id-re-add map-lifecycle gap in this loop.
			//
			// transferOverrides is armed between
			// `commitRequestedPeerFailover` succeeding and
			// `notePeerTransferCommitted`, bounded by failoverAckTimeout (20s).
			// A stale override surviving an RG's removal meant a same-id re-add
			// inside that window SELF-PROMOTED TO PRIMARY -- reproduced at
			// master, with a control (identical remove+re-add without the
			// override stays secondary) that makes it a defect rather than an
			// observation.
			//
			// Narrow: a ~20s window per operator `request chassis cluster
			// failover`, requiring a config commit that removes and re-adds that
			// RG inside it. A race, not a steady state -- but the outcome is
			// dual-primary.
			m.clearPeerTransferOutOverrideLocked(id)
			// #8435, found by the struct-enumerated guard rather than named in
			// the issue: two more per-RG hold deadlines survived the boundary.
			//
			// Both fail SAFE where transferOverrides fails unsafe -- a
			// stale hold parks something in SECONDARY, where a stale override
			// promotes to PRIMARY -- and both self-expire on a timer. That is
			// why only the override produced a reproduced dual-primary, and it
			// is not a reason to leave them: they are deadlines protecting a
			// transition of an RG that no longer exists, and a same-id re-add
			// inheriting one is held in secondary for a window it never earned.
			delete(m.peerTransferCommitGraceUntil, id)
			delete(m.localTransferOutHoldUntil, id)
			// The rest of the per-RG failover-lifecycle authority. Every one of
			// these was found by the struct-enumerated guard, not by reading the
			// loop -- which is the point of enumerating rather than remembering.
			//
			// `failoverInProgress` is the sharpest: it exists so "a second
			// request for the same RG is rejected immediately". Its owner
			// token must be purged so a same-id re-add starts with no stale
			// reservation, while an old request's token-matched cleanup cannot
			// touch a newer reservation on the fresh incarnation.
			//
			// Purging `failoverGen` is the SAFE direction and worth stating,
			// because resetting a generation counter usually is not. The
			// supersede check is `gen != captured -> abandon`. Deleting the
			// entry makes a later read return 0, so an operation that captured
			// a non-zero generation on the OLD incarnation sees a mismatch and
			// abandons. Keeping the counter would let it match and clobber.
			delete(m.failoverInProgress, id)
			delete(m.failoverGen, id)
			delete(m.remoteTransferOutLeaseUntil, id)
			delete(m.remoteTransferOutLeaseReqID, id)
			delete(m.remoteTransferOutLeaseChannel, id)
			delete(m.remoteTransferOutLeaseAcked, id)
			delete(m.inFlightRemoteTransferOut, id)
			delete(m.preAbortedRemoteTransferOut, id)
			m.clearAbortedPeerTransferLocked(id)
			m.cancelAbortedTransferRetryLocked(id, "redundancy group removed")
			m.cancelMemberShimTakeoverLocked(id, "redundancy group removed") // #19140
			delete(m.operatorEpoch, id)
			delete(m.ownerlessPriorHolds, id)
			delete(m.groups, id)
		}
	}
	m.publishLocalPrimarySnapLocked()

	// Update heartbeat parameters.
	// #8642: `> 0` cannot see wrap — the residue is positive by construction.
	// A wrapped heartbeat interval is a 64ns ticker on the HA control channel,
	// which is CLAUDE.md's "adding a new control socket request at >1/s will
	// starve session installs" with the rate set to ~1.5e7/s. Out-of-range
	// falls back to the default rather than clamping to the maximum.
	//
	// #15669: an unset (deleted) stanza must revert to the default / empty
	// value, mirroring the takeoverHoldTime reset and the auth-key clearing
	// below. Writing only on a positive / non-empty value latched the last
	// committed value forever: deleting heartbeat-interval/threshold kept
	// the old cadence, and deleting control-interface kept the node in
	// cluster (readiness-gated) mode indefinitely.
	if d := config.MillisToDuration(cfg.HeartbeatInterval, 0); d > 0 {
		m.hbInterval = d
	} else {
		m.hbInterval = DefaultHeartbeatInterval
	}
	if cfg.HeartbeatThreshold > 0 {
		m.hbThreshold = cfg.HeartbeatThreshold
	} else {
		m.hbThreshold = DefaultHeartbeatThreshold
	}
	m.controlInterface = cfg.ControlInterface
	// #16751: own the never-seen clock in the Manager. While a control link
	// is configured the absence hold is only released by confirming the peer
	// absent (handlePeerNeverSeen) or by hearing the peer, and previously the
	// sole caller of that confirmation was the heartbeat receiver's timeout
	// loop — so when the heartbeat could not start at all (control interface
	// without an address, e.g. a back-to-back cable with no carrier while
	// the peer is powered off), nothing ever confirmed absence and every
	// non-preempt RG stayed secondary indefinitely, never even reaching the
	// readiness gate that arms the degraded fallback. Arming here covers
	// that case: after heartbeatStartupGrace the Manager confirms absence
	// itself, whether or not a receiver exists. The election below still
	// runs first (it holds while unconfirmed), and the helper is a no-op
	// once the peer has been seen or absence is already confirmed.
	m.armNeverSeenClockLocked()

	oldKeyConfigured := len(m.controlAuthKey) > 0 || len(m.controlAuthKeyAlt) > 0
	oldKeyDigest := controlAuthKeySetDigest(m.controlAuthKey, m.controlAuthKeyAlt)
	// #4107: plumb the control-channel PSK. Reveal() reads the cleartext
	// secret; it is stored as raw bytes and NEVER logged. Empty clears it
	// (reverts to legacy dual-accept). The slice is replaced, not mutated, so
	// the RLock read in controlLinkAuthKey() stays race-free.
	if k := cfg.ControlLinkAuthKey.Reveal(); k != "" {
		m.controlAuthKey = []byte(k)
	} else {
		m.controlAuthKey = nil
	}
	// #6630: the additional ACCEPTED key. Clearing it is the operator's
	// explicit FINALIZE step — the retired key stops being accepted on the
	// next commit, so the overlap is bounded by an operator action rather
	// than being permanent.
	if k := cfg.ControlLinkAuthKeyAlt.Reveal(); k != "" {
		m.controlAuthKeyAlt = []byte(k)
	} else {
		m.controlAuthKeyAlt = nil
	}
	// #16029: anchor/refresh the rotation-open stamp. Keyed on the
	// additional key alone (its set-digest component), not on presence
	// alone or on the whole accepted set: re-applying the identical
	// additional key (a routine commit, a daemon restart's first apply)
	// must not move the stamp, or any commit could launder the age of a
	// forgotten rotation; swapping the additional key is a NEW rotation
	// and re-anchors; clearing it (finalize) closes the window and clears
	// the stamp. The signing key is deliberately excluded — rotation
	// steps 3-4 swap it under an unchanged additional key, and that is
	// the same window, not a new one.
	if len(m.controlAuthKeyAlt) == 0 {
		m.controlLinkRotationOpenedAt = time.Time{}
		m.controlLinkRotationAltDigest = ""
	} else if altDigest := controlAuthKeySetDigest(nil, m.controlAuthKeyAlt); altDigest != m.controlLinkRotationAltDigest {
		m.controlLinkRotationOpenedAt = controlLinkRotationNow()
		m.controlLinkRotationAltDigest = altDigest
	}

	newKeyDigest := controlAuthKeySetDigest(m.controlAuthKey, m.controlAuthKeyAlt)
	if oldKeyDigest != newKeyDigest {
		m.controlLinkKeyGeneration++
	}
	keyConfigured := len(m.controlAuthKey) > 0 || len(m.controlAuthKeyAlt) > 0
	transportConfigured := clusterAuthorityTransportConfigured(cfg)
	if keyConfigured {
		switch source {
		case clusterConfigUpdateLocal:
			if !oldKeyConfigured || oldKeyDigest != newKeyDigest {
				m.noteUnkeyedKeyedLocked()
			} else {
				m.unkeyedGrace.keyConfigured.Store(true)
			}
		default:
			// Boot and peer configuration cannot clear expired recovery debt:
			// only a fresh authenticated heartbeat may release its hold.
			m.restoreUnkeyedKeyedStateLocked()
		}
	} else {
		switch source {
		case clusterConfigUpdateLocal:
			if oldKeyConfigured {
				m.noteUnkeyedKeyClearedLocked()
			} else {
				m.unkeyedGrace.keyConfigured.Store(false)
			}
			m.touchUnkeyedAuthorityLocked(transportConfigured)
		case clusterConfigUpdateBoot:
			m.unkeyedGrace.keyConfigured.Store(false)
			m.touchUnkeyedAuthorityLocked(transportConfigured)
		case clusterConfigUpdatePeer:
			// Peer key-clear cannot create or move a local grace anchor. It
			// fails closed when no original cutoff remains or when clearing
			// a previously keyed posture whose elapsed interval is unknowable.
			if oldKeyConfigured && transportConfigured {
				m.unkeyedGrace.peerKeyClearPending.Store(true)
			}
			m.unkeyedGrace.keyConfigured.Store(false)
			m.closePeerKeyClearWithoutGraceLocked(transportConfigured, oldKeyConfigured)
			m.unkeyedGrace.peerKeyClearPending.Store(false)
		}
	}

	// #15262: anchor the fabric rollout grace at the FIRST keying of the
	// current accepted-key set, persisted in node state, not at this
	// process's in-memory no-key -> key transition. A restart under an
	// unchanged set restores the persisted first-keyed time (and keeps
	// the earliest of it and any in-memory anchor, so a backwards clock
	// step cannot extend the grace); a changed set is a new first keying
	// and re-anchors. Clearing the set clears the anchor AND deletes the
	// persisted record (#16027), so reinstalling the same key is a fresh
	// first keying (a stale record would otherwise be restored by digest
	// match and deny the reinstall any grace).
	if !keyConfigured {
		if !m.controlLinkUnkeyedAlarmLogged {
			slog.Error("cluster: control-link PSK absent; unauthenticated heartbeat and session-sync authority remains accepted (legacy dual-accept, #16016)")
			m.controlLinkUnkeyedAlarmLogged = true
		}
		m.controlAuthKeyConfiguredAt = time.Time{}
		m.setControlAuthKeySetDigestLocked("")
		deleteFabricAuthGraceAnchor(fabricAuthGraceStatePath)
		// #16022: with no key there is no digest to scope the durable latch
		// to. Drop the in-memory latch/floor and the file, so a later
		// re-keying starts unlatched (the migration window) instead of
		// resurrecting a latch armed under a retired key.
		m.hbAuth.mu.Lock()
		m.hbAuth.peerEpochReconcileGeneration++
		m.hbAuth.clearPeerEpochLocked()
		m.hbAuth.peerEpochKeySetDigest = ""
		m.hbAuth.peerEpochPersistChecked = false
		m.hbAuth.peerEpochCheckedGeneration = 0
		m.hbAuth.mu.Unlock()
		clearPeerEpochState(peerEpochStatePath)
	} else {
		m.controlLinkUnkeyedAlarmLogged = false
		digest := controlAuthKeySetDigest(m.controlAuthKey, m.controlAuthKeyAlt)
		// Bump the reconcile generation whenever the accepted set textual
		// digest changes, before reconcile can run. A concurrent
		// StartHeartbeat reconcile snapshots this value and refuses to
		// install if it moved during its file read.
		m.hbAuth.mu.Lock()
		if m.hbAuth.peerEpochKeySetDigest != digest {
			m.hbAuth.peerEpochReconcileGeneration++
		}
		m.hbAuth.mu.Unlock()
		if digest != m.controlAuthKeySetDigest || m.controlAuthKeyConfiguredAt.IsZero() {
			now := fabricAuthGraceNow()
			anchor := now
			if persisted := loadFabricAuthGraceAnchor(fabricAuthGraceStatePath, digest); !persisted.IsZero() && persisted.Before(anchor) {
				anchor = persisted
			}
			m.controlAuthKeyConfiguredAt = anchor
			m.setControlAuthKeySetDigestLocked(digest)
			if anchor.Equal(now) {
				// A future-dated persisted stamp clamped to now also lands
				// here (#16027); persisting would overwrite the stamp and
				// lose the original first-keyed time for when the clock
				// recovers. Only a record that is absent or already at
				// `now` may be (re)written: when the on-disk stamp is in
				// the future, leave it alone.
				if onDisk := loadFabricAuthGraceAnchorRaw(fabricAuthGraceStatePath, digest); onDisk.IsZero() || !onDisk.After(now) {
					persistFabricAuthGraceAnchor(fabricAuthGraceStatePath, digest, anchor)
				}
			}
		}
		// #16022: restore (or drop, on a key-set change) the durable
		// downgrade latch/floor for the CURRENT accepted set. Done on every
		// keyed apply — not only when the digest changed — because the
		// first apply after a daemon restart is the restore, and it must
		// happen whether or not the fabric anchor moved. Reconciliation is
		// idempotent per digest, so a routine re-apply costs one lock.
		//
		// NOTE: m.mu is held here (UpdateConfig's contract), and
		// reconcilePeerEpochState takes hbAuth.mu — the same order
		// admitFrame's callers already use (m.mu is never taken under
		// hbAuth.mu on the receive path; handlePeerHeartbeat runs after
		// admitAuthed returns and its lock is released).
		m.reconcilePeerEpochState(digest)
	}

	// Update peer fencing config.
	m.peerFencing = cfg.PeerFencing
	// #19116: restore a same-boot lone-owner peer-known-down lease ONLY during
	// boot config load (UpdateConfigFromBoot), after controlInterface, key set,
	// and unkeyed-grace posture are settled; day-2/peer updates only validate
	// that the control-link and key-set posture still match.
	if source == clusterConfigUpdateBoot {
		m.reconcilePeerKnownDownAtBootLocked()
	} else {
		m.validatePeerKnownDownConfigLocked()
	}

	// Update takeover hold time. Zero or negative resets to the default
	// immediate-takeover behavior.
	if cfg.TakeoverHoldTime < 0 {
		slog.Warn("cluster: invalid negative takeover hold time, using default immediate takeover",
			"takeover_hold_time_ms", cfg.TakeoverHoldTime)
	}
	// #8642: as above. A wrapped hold collapses to ~64ns, so takeover becomes
	// immediate on exactly the configuration that asked for it not to be.
	if d := config.MillisToDuration(cfg.TakeoverHoldTime, 0); d > 0 {
		m.takeoverHoldTime = d
	} else {
		m.takeoverHoldTime = DefaultTakeoverHoldTime
	}

	// Reconcile installed interface-monitor debt against the new desired
	// monitor set BEFORE electing, so a monitor the operator just removed or
	// changed cannot strand this node with stale weight debt (#5080).
	m.reconcileMonitorDebtsLocked(cfg)

	if m.monitor != nil {
		m.monitor.UpdateGroups(cfg.RedundancyGroups)
	}

	// Election: use peer-aware if peer is alive, otherwise single-node.
	if m.peerAlive {
		m.runElection()
	} else {
		m.electSingleNode()
	}
	// #19116: re-evaluate lone-owner lease persistence after config changes
	// (e.g. RG removal or weight change leaving zero local primaries).
	if !m.peerAlive || m.peerKnownDownOnDisk || m.isPeerKnownDownClearPending() {
		m.maybeSyncPeerKnownDownLocked(true)
	}
}

// snapshotGroupStatesLocked copies all local redundancy group states and the
// transfer-readiness callback under m.mu.RLock/Lock (#20661). Callers enrich
// TransferReady outside the lock via enrichGroupTransferReadiness.
func (m *Manager) snapshotGroupStatesLocked() ([]RedundancyGroupState, func(int) (bool, []string)) {
	states := make([]RedundancyGroupState, 0, len(m.groups))
	for _, rg := range m.groups {
		cp := *rg
		if len(rg.MonitorFails) > 0 {
			cp.MonitorFails = make([]string, len(rg.MonitorFails))
			copy(cp.MonitorFails, rg.MonitorFails)
		}
		if len(rg.ReadinessReasons) > 0 {
			cp.ReadinessReasons = make([]string, len(rg.ReadinessReasons))
			copy(cp.ReadinessReasons, rg.ReadinessReasons)
		}
		states = append(states, cp)
	}
	sort.Slice(states, func(i, j int) bool {
		return states[i].GroupID < states[j].GroupID
	})
	return states, m.transferReadinessFn
}

func enrichGroupTransferReadiness(states []RedundancyGroupState, fn func(int) (bool, []string)) {
	if fn != nil {
		for i := range states {
			ready, reasons := fn(states[i].GroupID)
			states[i].TransferReady = ready
			if len(reasons) > 0 {
				states[i].TransferReadinessReasons = append([]string(nil), reasons...)
			}
		}
		return
	}
	for i := range states {
		states[i].TransferReady = true
	}
}

// GroupStates returns a snapshot of all redundancy group states.
func (m *Manager) GroupStates() []RedundancyGroupState {
	m.mu.RLock()
	states, fn := m.snapshotGroupStatesLocked()
	m.mu.RUnlock()

	enrichGroupTransferReadiness(states, fn)
	return states
}

// DataGroupIDs returns the configured non-control redundancy groups in
// ascending order. RG0 is reserved for control-plane ownership and is omitted.
func (m *Manager) DataGroupIDs() []int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dataGroupIDsLocked()
}

// GroupIDs returns every configured redundancy group, RG0 included, in
// ascending order. Like DataGroupIDs it runs no transfer-readiness callback
// (#19169): GroupStates and GroupState call transferReadinessFn for each group
// they return, which in production reaches routing discovery and FRR queries
// (up to 2 s per group). Callers that need only the IDs, on HA hot paths, use
// this instead.
func (m *Manager) GroupIDs() []int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]int, 0, len(m.groups))
	for rgID := range m.groups {
		ids = append(ids, rgID)
	}
	sort.Ints(ids)
	return ids
}

// LocalGroupState returns this node's state for rgID, and whether the manager
// knows the group at all. One RLock, no allocation, no transfer-readiness
// callback (#19169): GroupState runs that callback (routing and FRR queries,
// up to 2 s), which a caller that needs only the state must not pay on an HA
// path.
func (m *Manager) LocalGroupState(rgID int) (NodeState, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rg, ok := m.groups[rgID]
	if !ok {
		return StateSecondary, false
	}
	return rg.State, true
}

// GroupMonitorFailures is one group's ID and its current monitor failures.
type GroupMonitorFailures struct {
	GroupID      int
	MonitorFails []string
}

// MonitorFailuresByGroup returns every configured group's monitor failures, in
// ascending group order, with no transfer-readiness callback (#19169). It is
// for the transit gate's election-debt tick, which installs and clears
// monitor debt on every group and must not wait on readiness probes: that
// debt is what moves the RGs away from a sick helper.
func (m *Manager) MonitorFailuresByGroup() []GroupMonitorFailures {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]GroupMonitorFailures, 0, len(m.groups))
	for rgID, rg := range m.groups {
		var fails []string
		if len(rg.MonitorFails) > 0 {
			fails = append([]string(nil), rg.MonitorFails...)
		}
		out = append(out, GroupMonitorFailures{GroupID: rgID, MonitorFails: fails})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

// dataGroupIDsLocked is DataGroupIDs for callers already holding m.mu
// (read or write). #16475: Go's sync.RWMutex prohibits recursive read
// locking — a writer queued between the outer and inner RLock wedges
// the mutex for good — so no m.mu holder may call DataGroupIDs.
func (m *Manager) dataGroupIDsLocked() []int {
	ids := make([]int, 0, len(m.groups))
	for rgID := range m.groups {
		if rgID == 0 {
			continue
		}
		ids = append(ids, rgID)
	}
	sort.Ints(ids)
	return ids
}

// GroupState returns the state for a specific redundancy group, or nil if not found.
func (m *Manager) GroupState(rgID int) *RedundancyGroupState {
	m.mu.RLock()
	rg, ok := m.groups[rgID]
	if !ok {
		m.mu.RUnlock()
		return nil
	}
	cp := *rg
	if len(rg.MonitorFails) > 0 {
		cp.MonitorFails = make([]string, len(rg.MonitorFails))
		copy(cp.MonitorFails, rg.MonitorFails)
	}
	if len(rg.ReadinessReasons) > 0 {
		cp.ReadinessReasons = make([]string, len(rg.ReadinessReasons))
		copy(cp.ReadinessReasons, rg.ReadinessReasons)
	}
	fn := m.transferReadinessFn
	m.mu.RUnlock()
	if fn != nil {
		cp.TransferReady, cp.TransferReadinessReasons = fn(rgID)
		if len(cp.TransferReadinessReasons) > 0 {
			cp.TransferReadinessReasons = append([]string(nil), cp.TransferReadinessReasons...)
		}
	} else {
		cp.TransferReady = true
	}
	return &cp
}

// localGroupPrimarySnap is an immutable, atomically published projection of
// m.groups membership and StatePrimary flags (#19209).
//
// Reads (LocalGroupPrimary, IsLocalPrimary, IsLocalPrimaryAny) perform a
// single atomic pointer load with zero locks and zero allocations. This
// eliminates the userspace.Manager.mu -> cluster.Manager.mu.RLock AB-BA
// deadlock edge against WithLocalMastershipSnapshot (cluster.Manager.mu.RLock
// -> userspace.Manager.mu) and removes RWMutex contention from #8640's
// per-frame proxy-ARP hot path.
//
// Invariant: every mutation of m.groups (add/remove in updateConfig) or any
// local RedundancyGroupState.State (setLocalRGStateLocked) MUST call
// m.publishLocalPrimarySnapLocked() while holding m.mu.Lock().
type localGroupPrimarySnap struct {
	knownMask   uint64       // bit rgID set iff rgID in [0,63] is in m.groups
	primaryMask uint64       // bit rgID set iff rgID in [0,63] is StatePrimary
	overflow    map[int]bool // immutable map for rgID < 0 || rgID >= 64 (nil in normal configs)
}

// publishLocalPrimarySnapLocked builds and atomically publishes an immutable
// snapshot of m.groups membership and StatePrimary flags (#19209).
// Caller holds m.mu.Lock().
func (m *Manager) publishLocalPrimarySnapLocked() {
	snap := &localGroupPrimarySnap{}
	for id, rg := range m.groups {
		primary := rg != nil && rg.State == StatePrimary
		if id >= 0 && id < 64 {
			bit := uint64(1) << uint(id)
			snap.knownMask |= bit
			if primary {
				snap.primaryMask |= bit
			}
			continue
		}
		if snap.overflow == nil {
			snap.overflow = make(map[int]bool)
		}
		snap.overflow[id] = primary
	}
	m.localPrimarySnap.Store(snap)
}

// setLocalRGStateLocked publishes a local RG state transition. Caller holds
// m.mu. The generation changes only when local primary ownership changes;
// secondary-to-secondary transitions do not invalidate a bulk ownership view.
func (m *Manager) setLocalRGStateLocked(rg *RedundancyGroupState, state NodeState) {
	oldState := rg.State
	if oldState == state {
		return
	}
	rg.State = state
	if (oldState == StatePrimary) != (state == StatePrimary) {
		m.mastershipGen++
		rg.mastershipGen = m.mastershipGen
	}
	if state != StatePrimary {
		rg.clearDualActiveHold()
	}
	m.publishLocalPrimarySnapLocked()
}

// LocalMastershipSnapshot returns a coherent local-primary answer and its
// generation for one RG. It is intended for bulk ownership snapshots, not
// per-session paths.
func (m *Manager) LocalMastershipSnapshot(rgID int) (primary bool, generation uint64) {
	if m == nil {
		return false, 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if rg, ok := m.groups[rgID]; ok {
		return rg.State == StatePrimary, rg.mastershipGen
	}
	return false, 0
}

// WithLocalMastershipSnapshot runs apply while local RG ownership cannot
// change, but only if every captured RG generation is still current. Bulk
// stale cleanup calls this once per bounded delete batch so elections are
// never held off across a whole table sweep.
func (m *Manager) WithLocalMastershipSnapshot(snapshot map[int]uint64, apply func() error) (bool, error) {
	if m == nil || apply == nil {
		return false, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for rgID, generation := range snapshot {
		rg, ok := m.groups[rgID]
		if !ok {
			if generation != 0 {
				return false, nil
			}
			continue
		}
		if rg.mastershipGen != generation {
			return false, nil
		}
	}
	return true, apply()
}

// IsRGIneligibleForBulkOwnership reports whether rgID is currently unable to be
// elected primary by either node — either because it is unconfigured or
// administratively StateDisabled locally, or because this node is ineligible
// (kernelUpgradeHold, forcedSecondary, or weight 0) while the live peer also
// reports non-primary with StateDisabled or weight 0 (#19346).
//
// Transient hand-off gaps (StateSecondary, StateSecondaryHold, single-side
// weight-0 demotion while the peer has weight > 0, or active transfer
// overrides) return false so BulkAck stays withheld until ownership settles.
func (m *Manager) IsRGIneligibleForBulkOwnership(rgID int) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	rg, ok := m.groups[rgID]
	if !ok {
		return true
	}
	if rg.State == StateDisabled {
		return true
	}
	if rg.State == StatePrimary || rg.forcedPrimary {
		return false
	}
	localIneligible := m.kernelUpgradeHold || rg.forcedSecondary || rg.Weight == 0
	if !localIneligible || !m.peerAlive {
		return false
	}
	pg, ok := m.peerGroups[rgID]
	if !ok || pg.StateOverriddenLocally || pg.State == StatePrimary {
		return false
	}
	return pg.State == StateDisabled || pg.Weight == 0
}

// SetGroupStateForTesting forces an RG's local state without running an
// election. Test-only, mirroring SetPeerDHCPLeasesForTesting; not for
// production callers.
//
// It exists because the #6889 reconciliation is defined against the manager's
// AUTHORITATIVE RG0 state, and the divergence it corrects is precisely the one
// an election would never produce on its own — a state reached while the event
// announcing it was dropped. Driving a real election would reproduce the state
// and the delivered event together, which is the case that was never broken.
func (m *Manager) SetGroupStateForTesting(rgID int, st NodeState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rg, ok := m.groups[rgID]; ok {
		m.setLocalRGStateLocked(rg, st)
	}
}

// SetPeerGroupStateForTesting injects the peer's last advertised RG state
// without running an election. Test-only; it exercises consumers of
// IsPeerPrimary without requiring a heartbeat socket.
func (m *Manager) SetPeerGroupStateForTesting(rgID int, st NodeState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peerGroups == nil {
		m.peerGroups = make(map[int]PeerGroupState)
	}
	pg := PeerGroupState{GroupID: rgID, State: st, wireState: st}
	if st != StateDisabled && st != StateLost {
		pg.Weight = maxRedundancyGroupWeight
		pg.takeoverReady = true
		pg.takeoverReadyKnown = true
	}
	m.peerGroups[rgID] = pg
	m.peerAlive = true
	m.lastPeerHeartbeatAt = time.Now()
}

// SetPeerHeartbeatAgeForTesting backdates the last admitted peer heartbeat,
// for the #18715 ownerless-accept freshness check. Test-only.
func (m *Manager) SetPeerHeartbeatAgeForTesting(age time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastPeerHeartbeatAt = time.Now().Add(-age)
}

// IsLocalPrimary returns true if this node is primary for the given RG.
//
// #19209: wait-free and allocation-free via localPrimarySnap so callers
// holding another lock (such as userspace.Manager.mu) can never invert against
// cluster.Manager.mu.
func (m *Manager) IsLocalPrimary(rgID int) bool {
	primary, _ := m.LocalGroupPrimary(rgID)
	return primary
}

// LocalGroupPrimary reports whether this node is primary for rgID, and whether
// the manager knows the group at all.
//
// #8640: this exists as a distinct accessor because its caller is the
// proxy-ARP responder, which runs PER INBOUND ARP FRAME on a socket any host on
// the segment can drive. `GroupState` is the natural-looking call and is wrong
// there: it copies the whole RedundancyGroupState, allocates for MonitorFails
// and ReadinessReasons when either is non-empty, and invokes
// `transferReadinessFn` — an arbitrary readiness computation — outside the
// lock. That is a per-frame allocation and callback on an attacker-drivable
// path. `IsLocalPrimary` avoids all of it but collapses "unknown group" into
// `false`, which the responder must distinguish: unknown has to fall back to
// the older signal rather than suppress.
//
// #19209: served wait-free from the atomically published localPrimarySnap
// (one atomic pointer load, zero locks, zero allocations) so callers holding
// userspace.Manager.mu cannot deadlock against WithLocalMastershipSnapshot
// (which holds cluster.Manager.mu.RLock across userspace.Manager.mu) and a
// queued cluster.Manager.mu.Lock writer.
func (m *Manager) LocalGroupPrimary(rgID int) (primary bool, known bool) {
	if m == nil {
		return false, false
	}
	snap := m.localPrimarySnap.Load()
	if snap == nil {
		return false, false
	}
	if rgID >= 0 && rgID < 64 {
		bit := uint64(1) << uint(rgID)
		if snap.knownMask&bit == 0 {
			return false, false
		}
		return snap.primaryMask&bit != 0, true
	}
	if snap.overflow == nil {
		return false, false
	}
	primary, known = snap.overflow[rgID]
	return primary, known
}

// ReconcileGroupSnapshot captures local group membership, local primary role,
// and peer primary/alive state for one RG from a single coherent manager lock
// hold so timed-out failover reconciliation distinguishes a removed local
// group from a known local secondary (#20672).
type ReconcileGroupSnapshot struct {
	LocalKnown   bool
	LocalPrimary bool
	PeerAlive    bool
	PeerPrimary  bool
}

// ReconcileGroupState returns a coherent local-membership and local/peer
// primary snapshot for rgID under a single m.mu.RLock (#20672).
func (m *Manager) ReconcileGroupState(rgID int) ReconcileGroupSnapshot {
	if m == nil {
		return ReconcileGroupSnapshot{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var snap ReconcileGroupSnapshot
	if rg, ok := m.groups[rgID]; ok {
		snap.LocalKnown = true
		snap.LocalPrimary = rg.State == StatePrimary
	}
	snap.PeerAlive = m.peerAlive
	if m.peerAlive {
		if pg, ok := m.peerGroups[rgID]; ok {
			snap.PeerPrimary = pg.State == StatePrimary
		}
	}
	return snap
}

// IsPeerPrimary reports whether the PEER node is primary for the given RG,
// per the last heartbeat-advertised peer group state. It returns false when the
// peer is not alive, the RG is unknown to the peer, or the peer is in any
// non-primary state (secondary, secondary-hold, election, disabled, lost).
//
// MonitorInterface uses this to proxy a locally-present RETH ONLY when the peer
// actually OWNS the RG. Proxying merely because the LOCAL node is not primary
// lets two non-primary nodes (both-secondary / election / sync-hold) forward
// the request to each other in an A->B->A loop that storms
// connections/streams/goroutines (#5497).
func (m *Manager) IsPeerPrimary(rgID int) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.peerAlive {
		return false
	}
	if pg, ok := m.peerGroups[rgID]; ok {
		return pg.State == StatePrimary
	}
	return false
}

// ipMonitorPeerView is a value snapshot of the local/peer election posture for
// one RG, consulted by Monitor.releaseIPTargetState outside mon.mu (#19341).
type ipMonitorPeerView struct {
	localPrimary        bool
	peerAlive           bool
	hasPeerGroup        bool
	peerState           NodeState
	peerStateOverridden bool
	peerWeight          int
	localWouldPreempt   bool
	hbInterval          time.Duration
}

// ipMonitorPeerSnapshot returns the peer/election posture for rgID under
// m.mu.RLock. Monitor calls this OUTSIDE mon.mu (preserving the #6550
// m.mu -> mon.mu lock order) when deciding whether an unmeasurable secondary
// may release a dampened IP-monitoring DOWN state (#19341).
func (m *Manager) ipMonitorPeerSnapshot(rgID int) ipMonitorPeerView {
	if m == nil {
		return ipMonitorPeerView{hbInterval: DefaultHeartbeatInterval}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	hbInterval := m.hbInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	rg, hasRG := m.groups[rgID]
	view := ipMonitorPeerView{
		localPrimary: hasRG && rg.State == StatePrimary,
		peerAlive:    m.peerAlive,
		hbInterval:   hbInterval,
	}
	if !m.peerAlive {
		return view
	}
	pg, ok := m.peerGroups[rgID]
	if !ok {
		return view
	}
	view.hasPeerGroup = true
	view.peerState = pg.State
	view.peerStateOverridden = pg.StateOverriddenLocally
	view.peerWeight = pg.Weight
	if hasRG && rg.Preempt {
		if rg.LocalPriority > pg.Priority || (rg.LocalPriority == pg.Priority && m.nodeID < m.peerNodeID) {
			view.localWouldPreempt = true
		}
	}
	return view
}

// PeerPrimaryRGs returns the data redundancy groups the peer currently
// owns as primary, per the last heartbeat-advertised peer group state,
// in ascending RG order. It reports peerAlive=false when no peer
// heartbeat is live, so a caller reconciling a timed-out forwarded
// failover (#15081) can distinguish "unknown — peer unreachable" (no
// verdict) from "peer reachable and not primary for these RGs" (the
// transfer did not commit on the peer). RG0 (control plane) is not a
// data failover target and is never included.
func (m *Manager) PeerPrimaryRGs() (rgs []int, peerAlive bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.peerAlive {
		return nil, false
	}
	for _, rgID := range m.dataGroupIDsLocked() {
		if pg, ok := m.peerGroups[rgID]; ok && pg.State == StatePrimary {
			rgs = append(rgs, rgID)
		}
	}
	return rgs, true
}

// IsLocalPrimaryAny returns true if this node is primary for any RG.
//
// #19209: wait-free and allocation-free via localPrimarySnap.
func (m *Manager) IsLocalPrimaryAny() bool {
	if m == nil {
		return false
	}
	snap := m.localPrimarySnap.Load()
	if snap == nil {
		return false
	}
	if snap.primaryMask != 0 {
		return true
	}
	for _, primary := range snap.overflow {
		if primary {
			return true
		}
	}
	return false
}

// LocalPriorities returns a map of redundancy group ID to VRRP priority.
// Primary RGs get priority 200, all others get 100.
//
// #14404: while the kernel-upgrade election hold is armed every RG reports
// priority 0. Cluster election already holds the node secondary, but RETH
// VRRP is a parallel promotion path: a held secondary advertising 100 can
// dead-master-promote (zero peer adverts) and forward on an unverified
// kernel. Priority 0 is the suppressed value for this purpose;
// CollectRethInstances preserves an explicit held 0 instead of defaulting
// it to 100, and the VRRP manager refuses MASTER while held (defense in
// depth), so 0 here does not fabricate a resign advert from a BACKUP.
func (m *Manager) LocalPriorities() map[int]int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make(map[int]int, len(m.groups))
	for _, rg := range m.groups {
		if m.kernelUpgradeHold {
			result[rg.GroupID] = 0
		} else if rg.State == StatePrimary {
			result[rg.GroupID] = 200
		} else {
			result[rg.GroupID] = 100
		}
	}
	return result
}

// clampNodePriority bounds a configured redundancy-group node priority into the
// range the #4880 commit gate enforces, warning once per apply when it has to.
//
// #8597 (muse-004 K17): this closes the priority domain where pkg/cluster reads
// it, exactly as ClampInterfaceMonitorWeight closes the weight domain — see
// that helper's doc for why the strict gate alone is not enough (the tolerant
// Store.Load / Store.SyncApply ingress downgrades it to a warning per #1960, so
// a persisted or peer-pushed config carries the raw value in).
//
// BOTH assignment sites in UpdateConfig go through it. The new-group and
// existing-group branches are two copies of one decision, and a clamp applied
// to only one of them would leave a config that is re-applied (rather than
// first applied) still installing the raw value — the more common path on a
// running box, not the rarer one.
//
// With the domain closed here, the uint16 wire cast in buildHeartbeat is an
// identity and clampWirePriority is a last belt rather than the fix, which is
// the same relationship clampWireWeight documents for the weight field.
func clampNodePriority(rgID, pri int) int {
	bounded, clamped := config.ClampRedundancyGroupNodePriority(pri)
	if clamped {
		slog.Warn("cluster: redundancy-group node priority out of range; clamping",
			"rg", rgID, "configured", pri, "effective", bounded,
			"range", fmt.Sprintf("%d..%d",
				config.MinRedundancyGroupNodePriority, config.MaxRedundancyGroupNodePriority),
			"issue", "#8597")
	}
	return bounded
}
