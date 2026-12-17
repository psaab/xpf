package userspace

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func (m *Manager) nowTime() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) recordHelperStatusLocked(status *ProcessStatus, observedAt ...time.Time) {
	publishedAt := m.nowTime()
	if len(observedAt) > 0 && !observedAt[0].IsZero() {
		publishedAt = observedAt[0]
	}
	// #19470: fold per-queue SojournWindowPeakNS into the 60 s rolling window
	// before caching so 1 Hz status polls never overwrite spikes unread before
	// slower Prometheus scrapes or CLI reads.
	m.cosSojournWindow.observe(publishedAt, status)
	// #13294: the retained XDP shim counters live in a manager-owned pinned
	// map, not the helper status payload. Refresh them on every publication so
	// status and the existing Prometheus collector see actual degraded drops.
	status.DegradedPathCounters = m.readDegradedPathStatsLocked()
	// #16241 / #20887: per-arm dispatch hit counters, same pinned-map
	// projection. Only collect while XDP tracing is enabled so disabled tracing
	// skips all 28 per-CPU map lookups per status publication and clears any
	// stale trace counters.
	if m.xdpTraceEnabledLocked() {
		status.XDPBranchCounters = m.readXDPBranchStatsLocked()
	} else {
		status.XDPBranchCounters = nil
	}
	m.stampManagerStatusFieldsLocked(status)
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
	// #18689/#19492: stamp cache-publication freshness when a decoded helper
	// status is actually published into m.lastStatus / m.helperStatusView,
	// before stampHelperStatusLiveness so the returned copy and lock-free
	// Status()/CachedStatus() readers agree on the new publication timestamp.
	m.liveTrack.notePublishedStatus(m.procGen, publishedAt)
	*status = m.stampHelperStatusAge(*status)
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
	m.cosSojournWindow.reset()
	m.helperStatusView.Store(nil)
	m.helperStatusObserved = false
	m.setCtrlFailedClosedLocked(false)
	m.liveTrack.clearPublishedStatus(m.procGen)
	m.publishHAWatchdogSnapshotLocked()
}

func helperStatusStale(age time.Duration) bool {
	return age >= helperWedgeMinSpan
}

// HelperStatusAgeAndStale reports the age of the last decoded helper status
// published into the manager cache (#18689, #19492), or the generation-start
// age while a cached status has never had a full publication (e.g. startup
// ping). Answered-but-unapplied polls (errStatusDecode or failed status apply)
// do not refresh this clock. A missing cached status or retired generation has
// undefined age (-1) and is not stale.
func (m *Manager) HelperStatusAgeAndStale() (time.Duration, bool) {
	if m == nil {
		return -1, false
	}
	return m.helperStatusAgeAndStale(m.helperStatusView.Load() != nil)
}

func (m *Manager) helperStatusAgeAndStale(hasCachedStatus bool) (time.Duration, bool) {
	age := m.liveTrack.statusPublishAge(time.Now(), hasCachedStatus)
	return age, helperStatusStale(age)
}

func (m *Manager) stampHelperStatusAge(status ProcessStatus) ProcessStatus {
	status.HelperStatusAge, status.HelperStatusStale = m.helperStatusAgeAndStale(true)
	status.HelperStatusAgeKnown = status.HelperStatusAge >= 0
	return status
}

func (m *Manager) stampHelperStatusLiveness(status ProcessStatus) ProcessStatus {
	status = m.stampHelperStatusAge(status)
	if m.ctrlFailedClosedAtomic.Load() {
		status.CtrlGateKnown = true
		status.CtrlEnabled = false
		status.IntentionalStandby = false
		status.CtrlHoldReasons = copyWithUniqueReason(status.CtrlHoldReasons, ctrlHoldReasonFailedClosed)
	}
	if until := m.linkCycleLeaseUntil.Load(); until != 0 && int64(linkCycleLeaseElapsed()) < until {
		status.CtrlGateKnown = true
		status.CtrlEnabled = false
		status.IntentionalStandby = false
		status.CtrlHoldReasons = copyWithUniqueReason(status.CtrlHoldReasons, ctrlHoldReasonLinkCycle)
	}
	return status
}

const (
	ctrlHoldReasonFailedClosed      = "userspace ctrl failed closed after status sync error"
	ctrlHoldReasonXSKLivenessFailed = "XSK receive liveness probe failed"
	ctrlHoldReasonPendingHAReplay   = "HA state replay pending"
	ctrlHoldReasonRGTransition      = "HA redundancy-group transition in flight"
	ctrlHoldReasonLinkCycle         = "RETH MAC link cycle in flight"
	ctrlHoldReasonHelperNotArmed    = "userspace helper forwarding not armed"
	ctrlHoldReasonHelperNotEnabled  = "userspace helper forwarding not enabled"
	ctrlHoldReasonBindingsNotReady  = "userspace bindings not registered and armed"
	ctrlHoldReasonNeighborsNotReady = "neighbor synchronization not ready"
	ctrlHoldReasonCtrlDisabled      = "userspace ctrl gate disabled"
)

func (m *Manager) setCtrlFailedClosedLocked(v bool) {
	m.ctrlFailedClosed = v
	m.ctrlFailedClosedAtomic.Store(v)
}

func (m *Manager) markCtrlDisabledLocked() {
	if m.ctrlWasEnabled {
		m.ctrlDisabledAt = m.bpfKtimeNs()
	}
	m.ctrlWasEnabled = false
}

// stampManagerStatusFieldsLocked stamps manager-owned mode, snapshot retry
// debt, and ctrl-gate verdict onto status under m.mu without touching
// publication freshness (#19350). Shared by recordHelperStatusLocked and
// ensureProcessLocked's ping cache paths so a warm or startup ping never
// overwrites manager-owned degraded state with zero-valued defaults.
func (m *Manager) stampManagerStatusFieldsLocked(status *ProcessStatus) {
	status.DataplaneMode = m.mode.String()
	status.ConfiguredMode = m.configuredMode.String()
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
	m.stampCtrlGateStatusLocked(status)
}

func copyWithUniqueReason(reasons []string, reason string) []string {
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	out := make([]string, len(reasons)+1)
	copy(out, reasons)
	out[len(reasons)] = reason
	return out
}

// isIntentionalStandbyLocked reports whether the manager deliberately holds
// forwarding disarmed on a healthy passive HA node with published snapshot and
// HA inventory, no configured or observed data redundancy groups, and no active
// redundancy groups, while capabilities are intact and no hold or failure
// condition is active (#19350).
func (m *Manager) isIntentionalStandbyLocked(status *ProcessStatus) bool {
	if !m.clusterHA || status == nil || !status.Capabilities.ForwardingSupported {
		return false
	}
	if !m.helperHAStatePublished || m.lastSnapshot == nil || m.publishedSnapshot == 0 || m.pendingWorkerArm {
		return false
	}
	if status.ForwardingArmed || status.Enabled {
		return false
	}
	if m.configHasDataRGLocked() {
		return false
	}
	for _, group := range m.haGroups {
		if group.Active || group.RGID > 0 {
			return false
		}
	}
	return !m.ctrlFailedClosed &&
		!m.xskLivenessFailed &&
		!m.rgTransitionInFlight.Load() &&
		!m.linkCycleInFlight() &&
		!m.snapshotRetryDebtLocked() &&
		!m.pendingHAStateReplay
}

// stampCtrlGateStatusLocked stamps Go's authoritative BPF userspace_ctrl gate
// verdict and hold reasons onto status unconditionally so reused structs never
// carry stale ctrl health (#19350). Caller holds m.mu.
func (m *Manager) stampCtrlGateStatusLocked(status *ProcessStatus) {
	status.CtrlGateKnown = true
	status.CtrlEnabled = m.ctrlWasEnabled && !m.ctrlFailedClosed
	status.XSKLivenessFailed = m.xskLivenessFailed
	status.XSKLivenessProven = m.xskLivenessProven
	status.PendingHAStateReplay = m.pendingHAStateReplay
	status.IntentionalStandby = false
	status.CtrlHoldReasons = nil

	var reasons []string
	add := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		for _, existing := range reasons {
			if existing == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	if m.ctrlFailedClosed {
		add(ctrlHoldReasonFailedClosed)
	}
	if m.xskLivenessFailed {
		add(ctrlHoldReasonXSKLivenessFailed)
	}
	if m.snapshotRetryDebtLocked() {
		add(fmt.Sprintf("snapshot retry debt outstanding (generation %d unpublished)", m.lastSnapshot.Generation))
	}
	if m.pendingHAStateReplay {
		add(ctrlHoldReasonPendingHAReplay)
	}
	if m.rgTransitionInFlight.Load() {
		add(ctrlHoldReasonRGTransition)
	}
	if m.linkCycleInFlight() {
		add(ctrlHoldReasonLinkCycle)
	}

	intentionalStandby := m.isIntentionalStandbyLocked(status)
	if !status.CtrlEnabled && intentionalStandby {
		status.IntentionalStandby = true
		return
	}

	if !intentionalStandby {
		if !status.Capabilities.ForwardingSupported && (!status.Enabled || len(status.Capabilities.UnsupportedReasons) > 0) {
			if len(status.Capabilities.UnsupportedReasons) > 0 {
				for _, r := range status.Capabilities.UnsupportedReasons {
					add("forwarding unsupported: " + r)
				}
			} else {
				add("forwarding unsupported by userspace helper")
			}
		}
		if !status.ForwardingArmed {
			add(ctrlHoldReasonHelperNotArmed)
		} else if !status.Enabled {
			add(ctrlHoldReasonHelperNotEnabled)
		} else if !status.CtrlEnabled && len(reasons) == 0 {
			probeBindingsReady, _ := m.bindingReadinessLocked(status)
			if !probeBindingsReady {
				add(ctrlHoldReasonBindingsNotReady)
			}
			if status.NeighborGeneration == 0 {
				add(ctrlHoldReasonNeighborsNotReady)
			}
		}
	}

	if !status.CtrlEnabled && len(reasons) == 0 {
		add(ctrlHoldReasonCtrlDisabled)
	}
	if len(reasons) > 0 {
		status.CtrlHoldReasons = reasons
	}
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

// errArmRequiresHAInventory refuses to arm a chassis-cluster helper that has
// never acknowledged an update_ha_state inventory (#7465, #19493).
var errArmRequiresHAInventory = errors.New(
	"refusing to arm forwarding: chassis-cluster helper has no HA inventory yet " +
		"(no successful update_ha_state); arming now would let the helper read an " +
		"empty ha_state as standalone and deliver host-destined traffic it should " +
		"gate on redundancy-group ownership",
)

// ensureForwardingArmAllowedLocked enforces every arm-direction safety gate
// shared across all set_forwarding_state{Armed: true} emitters — both the
// operator verb (SetForwardingArmed) and the unattended 1 Hz / apply reconcile
// (syncDesiredForwardingStateLocked) (#5648, #6165, #6722, #7465, #19493).
//
// Disarms (armed == false) MUST NOT call this helper: blocking a disarm would
// strand a helper forwarding on a config or HA state it cannot safely honor.
//
// Gate order:
//  1. Clustered HA-inventory publication (#7465/#19493): pure in-memory check
//     under m.mu before any wire RPC. Refuses arming when m.clusterHA &&
//     !m.helperHAStatePublished because the Rust per-packet gate reads an empty
//     ha_state as standalone (forwarding/ha.rs enforce_ha_resolution_snapshot)
//     and no status poll can ever satisfy this gate — only an acknowledged
//     update_ha_state via syncHAStateLocked can.
//  2. Required snapshot protocol (#5648/#6165/#6722): when a last-applied
//     snapshot is retained, refuses arming a helper whose accepted snapshot
//     protocol version cannot represent the snapshot (re-polling the helper
//     first so a helper that upgraded since the last tick still arms).
//
// Caller holds m.mu.
func (m *Manager) ensureForwardingArmAllowedLocked() error {
	if m.clusterHA && !m.helperHAStatePublished {
		return errArmRequiresHAInventory
	}
	if m.lastSnapshot != nil && m.lastSnapshot.Config != nil {
		if err := m.ensureRequiredSnapshotProtocolLocked(m.lastSnapshot); err != nil {
			return err
		}
	}
	return nil
}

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
	// #5648/#6722/#7465/#19493: fail closed on both the clustered HA-inventory
	// gate and the required-generation snapshot protocol gate through the same
	// shared helper syncDesiredForwardingStateLocked uses. Only armed==true is
	// gated — disarms must never be blocked.
	if armed {
		if err := m.ensureForwardingArmAllowedLocked(); err != nil {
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
