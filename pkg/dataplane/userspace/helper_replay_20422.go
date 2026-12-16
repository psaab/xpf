package userspace

// helperReplayPhase classifies when a helper-restart replay item may safely
// run relative to the initial post-restart apply_snapshot (#20422).
type helperReplayPhase uint8

const (
	// helperReplayPhasePreSnapshot items do not depend on snapshot-installed
	// forwarding/L2/pool tables and may replay immediately after ping on
	// helper bring-up (retaining pending debt for retry on failure).
	helperReplayPhasePreSnapshot helperReplayPhase = iota
	// helperReplayPhasePostSnapshot items depend on tables installed by
	// apply_snapshot (PBA pools, L2 bridge domains, MPLS egress, forwarding
	// groups, GeoIP). On bring-up they ONLY arm pending/reset acks; live RPC
	// replay runs after apply_snapshot succeeds.
	helperReplayPhasePostSnapshot
)

// helperReplayItem declares one feature's helper-restart recovery contract in
// a single table driven by bring-up, post-snapshot publish, and steady-state
// status ticks (#20422).
type helperReplayItem struct {
	name            string
	phase           helperReplayPhase
	onBringUpLocked func(*Manager)
	replayLocked    func(*Manager)
}

var helperReplayRegistry20422 = []helperReplayItem{
	{
		name:  "lb",
		phase: helperReplayPhasePreSnapshot,
		onBringUpLocked: func(m *Manager) {
			if m.lastLBSync != nil {
				m.lbSyncPending = true
				m.replayCachedLBLocked()
			}
		},
		replayLocked: func(m *Manager) {
			if m.lbSyncPending && m.lastLBSync != nil {
				m.replayCachedLBLocked()
			}
		},
	},
	{
		name:  "tailscale",
		phase: helperReplayPhasePreSnapshot,
		onBringUpLocked: func(m *Manager) {
			m.replayTailscaleStateLocked()
		},
		replayLocked: func(m *Manager) {
			if m.hasPendingTailscaleReplayLocked() {
				m.flushPendingTailscaleReplayLocked(true)
			}
		},
	},
	{
		name:  "pba",
		phase: helperReplayPhasePostSnapshot,
		onBringUpLocked: func(m *Manager) {
			m.armPBASyncReplayOnBringUpLocked()
		},
		replayLocked: func(m *Manager) {
			if m.pbaSyncPending {
				m.replayCachedPBALeasesLocked()
			}
		},
	},
	{
		name:  "evpn",
		phase: helperReplayPhasePostSnapshot,
		onBringUpLocked: func(m *Manager) {
			if len(m.lastEvpnDomains) > 0 {
				m.evpnSyncPending = true
			}
		},
		replayLocked: func(m *Manager) {
			if m.evpnSyncPending {
				m.replayCachedEVPNLocked()
			}
		},
	},
	{
		name:  "mpls",
		phase: helperReplayPhasePostSnapshot,
		onBringUpLocked: func(m *Manager) {
			if m.mplsDynamicSynced {
				m.mplsSyncPending = true
			}
		},
		replayLocked: func(m *Manager) {
			if m.mplsSyncPending {
				m.replayCachedMPLSLocked()
			}
		},
	},
	{
		name:  "pktio",
		phase: helperReplayPhasePreSnapshot,
		onBringUpLocked: func(m *Manager) {
			if m.lastPktIOSync != nil {
				m.pktioSyncPending = true
				m.replayCachedPktIOLocked()
			}
		},
		replayLocked: func(m *Manager) {
			if m.pktioSyncPending && m.lastPktIOSync != nil {
				m.replayCachedPktIOLocked()
			}
		},
	},
	{
		name:  "forwarding_groups",
		phase: helperReplayPhasePostSnapshot,
		onBringUpLocked: func(m *Manager) {
			m.resetForwardingGroupsHelperAckLocked()
		},
		replayLocked: func(m *Manager) {
			m.replayPendingForwardingGroupsLocked()
		},
	},
	{
		name:  "geoip",
		phase: helperReplayPhasePostSnapshot,
		onBringUpLocked: func(m *Manager) {
			m.resetGeoIPHelperAckLocked()
		},
		replayLocked: func(m *Manager) {
			if m.geoIPSyncPending {
				m.replayPendingGeoIPLocked()
			}
		},
	},
}

// runBringUpReplaysLocked executes every registered feature's bring-up action
// (pre-snapshot immediate replay or post-snapshot arm/reset). Caller holds m.mu.
func (m *Manager) runBringUpReplaysLocked() {
	for _, item := range helperReplayRegistry20422 {
		item.onBringUpLocked(m)
	}
}

// runPostSnapshotReplaysLocked replays all post-snapshot items (and retries any
// pre-snapshot items whose initial bring-up RPC failed, such as Tailscale) once
// apply_snapshot has landed on the helper. Caller holds m.mu.
func (m *Manager) runPostSnapshotReplaysLocked() {
	for _, item := range helperReplayRegistry20422 {
		item.replayLocked(m)
	}
}

// runSteadyStateReplaysLocked retries any pending helper-restart or transient
// replay debt on steady-state status ticks across every registered feature.
// Caller holds m.mu.
func (m *Manager) runSteadyStateReplaysLocked() {
	for _, item := range helperReplayRegistry20422 {
		item.replayLocked(m)
	}
}
