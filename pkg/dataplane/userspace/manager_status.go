package userspace

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func (m *Manager) recordHelperStatusLocked(status *ProcessStatus) {
	status.DataplaneMode = m.mode.String()
	status.ConfiguredMode = m.configuredMode.String()
	// #13294: the retained XDP shim counters live in a manager-owned pinned
	// map, not the helper status payload. Refresh them on every publication so
	// status and the existing Prometheus collector see actual degraded drops.
	status.DegradedPathCounters = m.readDegradedPathStatsLocked()
	// #16241: per-arm dispatch hit counters, same pinned-map projection.
	status.XDPBranchCounters = m.readXDPBranchStatsLocked()
	// #9642: stamp retry-debt health beside the mode classification (never
	// remapping it — parent review round 2: a mode flip would install kernel
	// blackhole routes that survive recovery). Assigned unconditionally so a
	// reused status struct cannot carry a stale true.
	status.SnapshotRetryDebt = false
	status.SnapshotRetryDebtGeneration = 0
	if m.snapshotRetryDebtLocked() {
		status.SnapshotRetryDebt = true
		status.SnapshotRetryDebtGeneration = m.lastSnapshot.Generation
	}
	status.RSTSuppressionDegraded = (len(m.lastRSTv4)+len(m.lastRSTv6) > 0) && !m.lastRSTInstallOK
	status.RSTSuppressionFailures = m.mapsSyncTelemetry.rstSuppressionFailures.Load()
	status.BindingsWatchdogRepairs = m.mapsSyncTelemetry.bindingsWatchdogRepairs.Load()
	status.BindingsWatchdogErrors = m.mapsSyncTelemetry.bindingsWatchdogErrors.Load()
	status.LocalAddrPruneSkipped = m.mapsSyncTelemetry.localAddrPruneSkipped.Load()
	// Stamp manager-owned policy-content diagnostics the helper does not carry
	// on round-trip. Entries include whole-snapshot refusals and DNS rules
	// quarantined to deny while sibling rules remain active.
	status.LastSnapshotRejectReasons = append([]string(nil), m.lastSnapshotRejectReasons...)
	// #3719: stamp the manager-owned zone-id-collision diagnostic (the helper
	// cannot carry it — the colliding zone was dropped before the wire) so the
	// degraded zone-isolation state is observable in `show`/metrics.
	status.ZoneIDCollisions = append([]string(nil), m.lastZoneIDCollisions...)
	es := m.eventStreamBase
	if m.eventStream != nil {
		es = addEventStreamStatus(es, m.eventStream.Status())
	}
	// Always publish this daemon-owned counter family, including while the
	// helper is stopped, so its series do not disappear during a restart.
	status.EventStream = &es
	// #18635: stamp a publication sequence only for a decoded helper status;
	// repeated CLI reads of this cache therefore carry the same value.
	m.helperStatusObservationSequence++
	status.HelperStatusObservationSequence = m.helperStatusObservationSequence
	// #18689: callers that immediately format this returned status need the
	// same age/stale view as Status()/CachedStatus(), without advancing the
	// status-poll clock for unrelated control-request replies.
	*status = m.stampHelperStatusLiveness(*status)
	m.setLastStatusLocked(*status)
	// #18775: feed per-link unstamped fabric-ingress drop counters from the
	// helper status already received here (zero extra control-socket traffic).
	observeFabricUnstampedIngressDrops(status)
}

// addEventStreamStatus combines the monotonic counters from a retired helper
// incarnation with the current stream. Paused and EventsSinceAck are
// incarnation-local transient state and therefore come only from current.
func addEventStreamStatus(base, current EventStreamStatus) EventStreamStatus {
	return EventStreamStatus{
		FramesRead:                 base.FramesRead + current.FramesRead,
		FramesWritten:              base.FramesWritten + current.FramesWritten,
		DecodeErrors:               base.DecodeErrors + current.DecodeErrors,
		SeqGaps:                    base.SeqGaps + current.SeqGaps,
		SessionSyncResyncs:         base.SessionSyncResyncs + current.SessionSyncResyncs,
		DecodeResyncSuppressed:     base.DecodeResyncSuppressed + current.DecodeResyncSuppressed,
		TelemetryGapResyncs:        base.TelemetryGapResyncs + current.TelemetryGapResyncs,
		PendingOverflowDisconnects: base.PendingOverflowDisconnects + current.PendingOverflowDisconnects,
		PeerCredRejections:         base.PeerCredRejections + current.PeerCredRejections,
		PolicyDenyEvents:           base.PolicyDenyEvents + current.PolicyDenyEvents,
		ScreenDropEvents:           base.ScreenDropEvents + current.ScreenDropEvents,
		ScreenAlarmEvents:          base.ScreenAlarmEvents + current.ScreenAlarmEvents,
		FilterLogEvents:            base.FilterLogEvents + current.FilterLogEvents,
		SessionCloseEvents:         base.SessionCloseEvents + current.SessionCloseEvents,
		SessionCreateEvents:        base.SessionCreateEvents + current.SessionCreateEvents,
		PolicyDenyDrops:            base.PolicyDenyDrops + current.PolicyDenyDrops,
		ScreenDropDrops:            base.ScreenDropDrops + current.ScreenDropDrops,
		FilterLogDrops:             base.FilterLogDrops + current.FilterLogDrops,
		SessionCloseDrops:          base.SessionCloseDrops + current.SessionCloseDrops,
		SessionCreateDrops:         base.SessionCreateDrops + current.SessionCreateDrops,
		UnknownFrameDrops:          base.UnknownFrameDrops + current.UnknownFrameDrops,
		Paused:                     current.Paused,
		EventsSinceAck:             current.EventsSinceAck,
	}
}

// stopEventStreamLocked retires the current event stream after preserving its
// daemon-owned cumulative counters. All callers hold m.mu.
func (m *Manager) stopEventStreamLocked() {
	if m.eventStreamCancel != nil {
		m.eventStreamCancel()
		m.eventStreamCancel = nil
	}
	if m.eventStream == nil {
		return
	}
	m.eventStream.Close()
	m.eventStreamBase = addEventStreamStatus(m.eventStreamBase, m.eventStream.Status())
	m.eventStreamBase.Paused = false
	m.eventStreamBase.EventsSinceAck = 0
	m.eventStream = nil
}

// UserspaceEventStreamStatus returns daemon-owned event-stream counters
// independently of helper status. Unlike Status(), this remains available
// while the helper is down.
func (m *Manager) UserspaceEventStreamStatus() EventStreamStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := m.eventStreamBase
	if m.eventStream != nil {
		status = addEventStreamStatus(status, m.eventStream.Status())
	}
	return status
}

// setLastStatusLocked stores a helper status AND the fact that one has been
// observed, so no caller can record the first without the second (#6691 round
// 10).
//
// The pair is what lets a required-protocol gate distinguish "a helper reported
// a version too old for this snapshot" from "no helper has reported at all" —
// two states that both leave ConfigSnapshotProtocolVersion at a value below
// ProtocolVersion, and only one of which is an incompatibility. Keeping them in
// one function is deliberate: a bool maintained separately at seven assignment
// sites is a bool that drifts, and a drifted one here silently re-arms the gate
// on absence.
func (m *Manager) setLastStatusLocked(status ProcessStatus) {
	m.lastStatus = status
	m.helperStatusView.Store(&status)
	m.helperStatusObserved = true
	// #9902 F-026: exactly one bump per publication (all callers hold m.mu).
	m.lastStatusSeq++
	m.publishHAWatchdogSnapshotLocked()
}

// republishLastStatusLocked publishes a manager-local mutation of the cached
// status without claiming that a helper observation occurred. Caller holds
// m.mu. Offline counter clears use this to refresh lock-free readers and the
// freshness sequence while preserving helperStatusObserved.
func (m *Manager) republishLastStatusLocked() {
	status := m.lastStatus
	m.helperStatusView.Store(&status)
	m.lastStatusSeq++
	m.publishHAWatchdogSnapshotLocked()
}

// clearLastStatusLocked forgets the helper status and the observation together.
// It is called where the helper is gone (stopLocked, a restart): a version read
// from a process that no longer exists is not an observation about the one that
// replaces it.
func (m *Manager) clearLastStatusLocked() {
	m.lastStatus = ProcessStatus{}
	m.helperStatusView.Store(nil)
	m.helperStatusObserved = false
	m.publishHAWatchdogSnapshotLocked()
}

func helperStatusStale(age time.Duration) bool {
	return age >= helperWedgeMinSpan
}

// HelperStatusAgeAndStale reports the age of the last answered status poll,
// or the generation-start age while a cached status has never been answered.
// A missing cached status or retired generation has undefined age (-1) and is
// not stale.
func (m *Manager) HelperStatusAgeAndStale() (time.Duration, bool) {
	if m == nil {
		return -1, false
	}
	return m.helperStatusAgeAndStale(m.helperStatusView.Load() != nil)
}

func (m *Manager) helperStatusAgeAndStale(hasCachedStatus bool) (time.Duration, bool) {
	age := m.liveTrack.statusAnswerAge(time.Now(), hasCachedStatus)
	return age, helperStatusStale(age)
}

func (m *Manager) stampHelperStatusLiveness(status ProcessStatus) ProcessStatus {
	status.HelperStatusAge, status.HelperStatusStale = m.helperStatusAgeAndStale(true)
	status.HelperStatusAgeKnown = status.HelperStatusAge >= 0
	return status
}

func (m *Manager) Status() (ProcessStatus, error) {
	view := m.helperStatusView.Load()
	if view == nil || view.PID == 0 {
		return ProcessStatus{}, errors.New("userspace dataplane helper not running or has not reported status")
	}
	return m.stampHelperStatusLiveness(*view), nil
}

// CachedStatus returns the most recent status published by the status poll.
// It is an atomic read so metrics and sampler callers do not contend with
// status reconciliation or control-socket I/O (#13093).
func (m *Manager) CachedStatus() (ProcessStatus, bool) {
	view := m.helperStatusView.Load()
	if view == nil || view.PID == 0 {
		return ProcessStatus{}, false
	}
	return m.stampHelperStatusLiveness(*view), true
}

// errLinkCycleInFlight refuses an operator worker-affecting verb while a RETH
// MAC link cycle owns the dataplane (#6871).
//
// The three verbs below — `request chassis cluster data-plane userspace
// forwarding|queue|binding ...` via the CLI (cli_request_chassis.go) and via
// gRPC SystemAction (server_diag_system_action.go) — are the SIXTH producer of
// the worker-respawn class, and the only one reachable from outside the daemon.
// Each ends in a helper handler that calls reconcile_status_bindings
// (handlers/forwarding.rs unconditionally on a set_forwarding_state;
// handlers/binding.rs and handlers/queue.rs when registration_changed), which
// reaches afxdp.reconcile and SPAWNS WORKER THREADS. Neither call site is
// serialized on the daemon's applySem — there is no applySem use anywhere in
// pkg/cli or pkg/grpcapi — so an operator or an automation can issue one in the
// window PrepareLinkCycle opens: the workers are joined, and the daemon has not
// reached setDown yet (up to externalCommandTimeout of `ethtool` per RETH
// member). Respawned workers then meet a NIC unmapping its UMEM pages, which is
// the use-after-unmap #5103 exists to prevent.
//
// The ctrl gate in applyHelperStatusLocked does NOT cover this. It correctly
// holds ctrl.Enabled=0, but the spawn happens INSIDE the helper, before the
// response this manager applies — so the gate cannot un-spawn what the request
// already started.
//
// Scoped at the verbs rather than centrally in requestLocked deliberately:
// requestLocked is also the transport for the link cycle's OWN "stop_workers",
// which PrepareLinkCycle sends AFTER it takes the lease, so a central gate would
// have to exempt exactly the requests that take and release the lease — an
// exemption list that is silently wrong the first time a request type is added.
//
// Both directions are refused, not only the arming one. A disarm/deregister does
// not spawn, but it still drives afxdp.reconcile's teardown arm across AF_XDP
// socket state that PrepareLinkCycle has just quiesced, and whether a given
// (registered, armed) pair reconciles at all is a per-verb helper-side detail
// (binding.rs and queue.rs reconcile only on registration_changed, forwarding.rs
// always). Excluding the whole window is simpler than tracking that. Nothing
// internal is blocked by the broader scope: unlike the #5648 protocol gate
// below — which is scoped to armed==true precisely because the daemon's own
// disarm paths must never be refused — these three verbs have NO caller inside
// the daemon. They are operator-interactive, and the cycle is seconds long.
var errLinkCycleInFlight = errors.New(
	"userspace: a RETH MAC link cycle is in flight (workers are joined and the " +
		"NIC is cycling); retry once the cycle completes")

func (m *Manager) SetForwardingArmed(armed bool) (ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	if m.linkCycleInFlight() {
		return m.lastStatus, errLinkCycleInFlight
	}
	if armed && !m.lastStatus.Capabilities.ForwardingSupported {
		if len(m.lastStatus.Capabilities.UnsupportedReasons) == 0 {
			return m.lastStatus, errors.New("userspace live forwarding is not supported for the current configuration")
		}
		return m.lastStatus, fmt.Errorf(
			"userspace live forwarding is not supported: %s",
			strings.Join(m.lastStatus.Capabilities.UnsupportedReasons, "; "),
		)
	}
	// #5648 (M43b): fail closed on a required-generation protocol mismatch.
	// The compile/publish paths (Compile, syncSnapshotLocked,
	// UpdatePolicyScheduleState) disarm the helper when its accepted config
	// snapshot protocol version is too old to honor a config that REQUIRES a
	// newer one (policy schedulers, persistent source NAT) —
	// ensureRequiredSnapshotProtocolLocked / disarmSnapshotProtocolFailureLocked.
	// An explicit arm request (operator `request`/gRPC, cli_request_chassis.go /
	// server_diag_system_action.go) must honor the SAME gate: arming here
	// without re-checking it would re-arm the STALE accepted image and forward
	// on a config the helper cannot represent — the fail-OPEN this closes.
	//
	// The gate is scoped, not a blanket refuse — but READ THE SCOPE CAREFULLY,
	// because #6722 widened it. ensureRequiredSnapshotProtocolLocked is a chain
	// of four. The first three (schedulers, persistent source NAT, scoped global
	// zone sets) are no-ops unless the last-applied config USES the feature they
	// name. The fourth, ensureEgressZoneProtocolLocked, takes no config at all:
	// every snapshot carries EgressZone, so it fires for ANY last-applied
	// config, an empty one included. What still scopes it is the OBSERVED helper
	// version — it returns nil when no handshake has yet reported one, which is
	// what keeps a down or still-starting helper from bricking commits (#1960).
	//
	// So since #6722 this call refuses an arm against a version-mismatched
	// helper regardless of what the config contains. That is deliberate: a
	// helper on the other side of the v5 contract cannot decode the snapshot at
	// all, so arming it forwards on whatever stale image it holds. It does not
	// endanger a rolling HA upgrade — each node talks only to its own helper,
	// and both halves move together (`make cluster-deploy` / `make
	// test-deploy`). Measured at both sites by
	// TestEgressZoneProtocolGatesBothArmPaths_6722, which drives an EMPTY
	// config.Config{} precisely so no sibling gate can be what answers.
	//
	// The chain re-polls the helper first, so one that has since upgraded
	// (accepted a current image) still arms normally. Only armed==true is gated
	// — the disarm paths (shutdown, disarmSnapshotProtocolFailureLocked) must
	// never be blocked, and this mirrors the ForwardingSupported guard above.
	if armed && m.lastSnapshot != nil && m.lastSnapshot.Config != nil {
		if err := m.ensureRequiredSnapshotProtocolLocked(m.lastSnapshot); err != nil {
			return m.lastStatus, err
		}
	}
	var status ProcessStatus
	req := ControlRequest{
		Type: "set_forwarding_state",
		Forwarding: &ForwardingControlRequest{
			Armed: armed,
		},
	}
	if err := m.requestLocked(req, &status); err != nil {
		return ProcessStatus{}, err
	}
	if !armed {
		// #9770: the disarm landed — workers joined, authority cleared — so rows the
		// spawn clear predates are now orphans. Reclaim them under the session fence
		// before any re-arm can publish. Never runs on arm or on RPC failure;
		// no-op post-enable by design (failback recovery needs those rows).
		m.drainAndClearSteeringRowsLocked("disarm")
	}
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return status, err
	}
	return status, nil
}

func (m *Manager) SetQueueState(queueID uint32, registered, armed bool) (ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	if m.linkCycleInFlight() {
		return m.lastStatus, errLinkCycleInFlight
	}
	var status ProcessStatus
	req := ControlRequest{
		Type: "set_queue_state",
		Queue: &QueueControlRequest{
			QueueID:    queueID,
			Registered: registered,
			Armed:      armed,
		},
	}
	if err := m.requestLocked(req, &status); err != nil {
		return ProcessStatus{}, err
	}
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return status, err
	}
	return status, nil
}

func (m *Manager) SetBindingState(slot uint32, registered, armed bool) (ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	if m.linkCycleInFlight() {
		return m.lastStatus, errLinkCycleInFlight
	}
	var status ProcessStatus
	req := ControlRequest{
		Type: "set_binding_state",
		Binding: &BindingControlRequest{
			Slot:       slot,
			Registered: registered,
			Armed:      armed,
		},
	}
	if err := m.requestLocked(req, &status); err != nil {
		return ProcessStatus{}, err
	}
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return status, err
	}
	return status, nil
}

func (m *Manager) InjectPacket(req InjectPacketRequest) (ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	if err := validateInjectPacketRequestForHelper(req, m.lastStatus); err != nil {
		return ProcessStatus{}, err
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "inject_packet", Packet: &req}, &status); err != nil {
		return ProcessStatus{}, err
	}
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return status, err
	}
	return status, nil
}

func (m *Manager) DrainSessionDeltas(max uint32) ([]SessionDeltaInfo, ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return nil, ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type: "drain_session_deltas",
		SessionDeltas: &SessionDeltaDrainRequest{
			Max: max,
		},
	})
	if err != nil {
		return nil, ProcessStatus{}, err
	}
	var status ProcessStatus
	if resp.Status != nil {
		status = *resp.Status
		if err := m.applyHelperStatusLocked(&status); err != nil {
			return resp.SessionDeltas, status, err
		}
	}
	return resp.SessionDeltas, status, nil
}

// ExportOwnerRGSessions issues ONE raw owner-RG export request.
//
// #9344: this is the low-level verb and it is NOT the way to gather a bulk HA
// window. `max > 0` here TRUNCATES — the helper drains the first `max` deltas
// and leaves the rest buffered — and since #5085 the receiver deletes every
// eligible session missing from the window it is given, so a truncated window
// destroys live sessions on the peer. `max = 0` avoids that by asking for the
// unbounded set, which is bounded only by MaxControlResponseBytes and crosses
// it at roughly 7.8k sessions/worker on a six-worker box.
//
// Use ExportOwnerRGSessionsPaged for a bulk window. It pages when the helper
// reports the paging contract, falls back to the unbounded request when it does
// not, and returns a COMPLETE window or an error.
func (m *Manager) ExportOwnerRGSessions(rgIDs []int, max uint32) ([]SessionDeltaInfo, ProcessStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return nil, ProcessStatus{}, errors.New("userspace dataplane helper not running")
	}
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type: "export_owner_rg_sessions",
		SessionExport: &SessionExportRequest{
			OwnerRGs: rgIDs,
			Max:      max,
		},
	})
	if err != nil {
		return nil, ProcessStatus{}, err
	}
	var status ProcessStatus
	if resp.Status != nil {
		status = *resp.Status
		if err := m.applyHelperStatusLocked(&status); err != nil {
			// #9699: never deltas together with an error; the owner-RG export
			// contract is one complete window or an error. (DrainSessionDeltas
			// keeps its own shape: drained deltas are consumed and must not be
			// discarded.)
			return nil, status, err
		}
	}
	return resp.SessionDeltas, status, nil
}
