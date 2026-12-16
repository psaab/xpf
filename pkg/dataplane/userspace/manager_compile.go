package userspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

var ErrPolicySchedulerProtocolIncompatible = errors.New("userspace policy scheduler snapshot protocol incompatible")

var ErrPersistentSourceNATProtocolIncompatible = errors.New("userspace persistent source NAT snapshot protocol incompatible")

// ErrScopedGlobalZoneSetProtocolIncompatible is the #5488 required-protocol
// gate sentinel: the committed config carries a policy whose scoped-global zone
// context holds MORE THAN ONE zone on a side, and the running helper's accepted
// ConfigSnapshotProtocolVersion predates the v4 contract in which the plural
// match_from_zones/match_to_zones snapshot fields are AUTHORITATIVE.
//
// Such a helper reads only the singular match_from_zone/match_to_zone, which
// carry the FIRST element (config.ScopeSingular), so it NARROWS the rule to one
// zone. For a `deny`/`reject` global that is a fail-OPEN — the zones dropped
// from the scope stop being denied and fall through to lower-precedence rules.
// For a `permit` it is a fail-closed correctness break. The gate is keyed on
// the multi-zone SHAPE rather than the action so it covers both directions.
var ErrScopedGlobalZoneSetProtocolIncompatible = errors.New("userspace scoped-global zone-set snapshot protocol incompatible")

// ErrNAT64RoutingInstanceListProtocolIncompatible is the #16049
// required-protocol gate sentinel: the committed config carries a
// NAT64 rule-set whose `from routing-instance` scope holds MORE THAN
// ONE routing-instance, and the running helper's accepted
// ConfigSnapshotProtocolVersion predates the v64 contract in which
// the plural from_routing_instances snapshot field is authoritative.
// Such a helper reads only the singular (first) member and TRUNCATES
// the scope — traffic from the dropped routing-instances is never
// translated. Same fail-closed shape as the #5488 zone-set gate.
var ErrNAT64RoutingInstanceListProtocolIncompatible = errors.New("userspace NAT64 routing-instance list snapshot protocol incompatible")

// ErrEgressZoneProtocolIncompatible is the #6722 required-protocol gate
// sentinel: the RUNNING helper advertises a ConfigSnapshotProtocolVersion that
// is not this binary's, so the two do not agree on what the interface rows mean.
//
// Unlike its siblings this gate is not keyed on a config SHAPE, because the
// change it fences is not optional for any config: every InterfaceSnapshot now
// carries the Go-decided EgressZone, and the v4 `reth_projection` field it
// replaced is gone. A field DELETION cannot ride an unchanged version — two
// binaries either side of it both advertise their number and read the same
// bytes differently.
//
// It is keyed on EQUALITY, not `>=`. The helper's own apply_snapshot and
// bump_fib_generation gates are exact-equality, so a helper at ANY other
// version refuses the snapshot outright; a `>=` gate would additionally stay
// green at exactly the colliding value, which is the shape this gate exists to
// catch.
//
// MEASURED, so the severity is not a guess: feeding the v4 Go builder's rows to
// the v5 helper on the reference cluster resolves egress zone 0 for BOTH
// ifindex 24 and ifindex 25, where origin/master and the matched v5 pair
// resolve `lan` and `wan`. Ifindex 25 loses a zone even the pre-#6722 helper
// resolved, so a mixed pairing is strictly worse than either endpoint rather
// than an intermediate state — a silent transit outage under `default-policy
// deny-all`, carrying a version number both sides agree on.
var ErrEgressZoneProtocolIncompatible = errors.New("userspace egress-zone snapshot protocol incompatible")

// ErrSecureTunnelProtocolIncompatible is the #5619/#6691 gate. The snapshot
// carries InterfaceSnapshot.SecureTunnel, and the helper's binding admission
// (include_userspace_binding_interface) is AUTHORITATIVE on it: a route-based
// IPsec xfrmi must not become an AF_XDP binding candidate.
//
// #6691 round 8: the flag is set by CONFIG ownership or by the KERNEL link
// kind, so this gate fires for a stale live xfrmi too — the case the operator
// cannot fix by editing the config. Round 9: the gate reads the flag off the
// SNAPSHOT instead of re-deriving it, so it cannot disagree with what was built.
// Round 11: it reads every CONTRIBUTOR's verdict off that snapshot
// (snapshotRequiresRefusalProtocol), because round 10's fabric-parent verdict is
// carried by no row and a row scan could not see it.
//
// A helper that predates the field ignores it and plans the candidate. That is
// not a lost optimisation — the helper's queue count is the GLOBAL MINIMUM
// across candidates (replan_bindings_from_candidates) and an xfrm interface has
// exactly ONE RX queue (numrxqueues 1; a single `rx-0` under
// /sys/class/net/<if>/queues, which is what userspaceRXQueueCount reads and
// ships). So an ignored flag re-plans EVERY physical interface on the box onto
// one queue and one worker: the #3091 single-worker regression, on a config
// this control plane has already decided is safe. Neither the version-equality
// check (same advertised version on both sides before the #5619 bumps) nor the
// snapshot content hash can see it, because nothing about the bytes is wrong —
// only the reader is.
var ErrSecureTunnelProtocolIncompatible = errors.New("userspace secure-tunnel snapshot protocol incompatible")

// ErrPMechProtocolIncompatible marks a snapshot whose nested route/policy
// inventory cannot be consumed by the running helper's P-MECH worker path.
var ErrPMechProtocolIncompatible = errors.New("userspace P-MECH snapshot protocol incompatible")

// requiredProtocolGateSentinels enumerates every "this config cannot be
// committed against the helper's current ConfigSnapshotProtocolVersion"
// sentinel produced by ensureRequiredSnapshotProtocolLocked. ApplyConfig
// disarms the helper (Armed=false, fail-closed) and returns one of these
// when the running helper is too old to honor the committed config. A
// commit that hits any of them MUST abort — i.e. the daemon must surface a
// failed commit to the operator rather than report success against a
// disarmed dataplane (#2138).
//
// The lenient-load doctrine (#1960) is unaffected, because abort changes
// behavior ONLY for daemon callers that surface the apply error to a human:
//   - Boot/restart of an already-persisted config goes through the void
//     applyConfig wrapper, which logs slog.Warn and swallows the error —
//     the node boots through (warn, not brick).
//   - Peer config-sync goes through syncAndApply, which DOES propagate the
//     error; its caller (handleConfigSync) logs slog.Error and returns the
//     error to configApplyLoop, which counts ConfigsApplyFailed and leaves the
//     config high-water mark UNADVANCED so the primary's re-push re-converges
//     the standby (M-2/#4151). When SyncApply already promoted the store, the
//     re-push short-circuits on the "already matches active" check and heals
//     the high-water; the node stays consistent with the peer (helper
//     disarmed, not bricked).
//
// Only the operator-facing commit path (commitAndApply /
// commitConfirmedAndApply) returns the abort to the committer.
//
// Every future ensureRequiredSnapshotProtocolLocked gate MUST add its
// sentinel here so the commit-abort policy can never silently omit it
// (the omission this list exists to prevent was exactly #2138: the
// persistent-source-NAT gate disarmed the helper but was missing from the
// daemon's abort set).
var requiredProtocolGateSentinels = []error{
	ErrPolicySchedulerProtocolIncompatible,
	ErrPersistentSourceNATProtocolIncompatible,
	ErrScopedGlobalZoneSetProtocolIncompatible,
	ErrNAT64RoutingInstanceListProtocolIncompatible,
	ErrEgressZoneProtocolIncompatible,
	ErrSecureTunnelProtocolIncompatible,
	ErrPMechProtocolIncompatible,
}

// IsRequiredProtocolGateError reports whether err is (or wraps) any
// required helper-protocol gate sentinel — the set that must abort a
// commit. The daemon commit policy (compileErrorMustAbortApply) delegates
// to this so the abort set has a single source of truth co-located with
// the sentinels and the ensureRequiredSnapshotProtocolLocked gate that
// emits them.
func IsRequiredProtocolGateError(err error) bool {
	for _, sentinel := range requiredProtocolGateSentinels {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// recordPolicyContentRejectionLocked tracks fail-closed content diagnostics for
// the just-built snapshot. Whole-snapshot refusal entries retain the helper's
// previous-good/default-deny state; DNS quarantine entries describe rules
// Rust accepts as deny while loading siblings. It records the result before
// publish and emits one warning on transition, not per apply.
func (m *Manager) recordPolicyContentRejectionLocked(reasons []string) {
	had := len(m.lastSnapshotRejectReasons) > 0
	now := len(reasons) > 0
	m.lastSnapshotRejectReasons = append([]string(nil), reasons...)
	switch {
	case now && !had:
		slog.Warn(
			"userspace: policy content requires fail-closed handling; see diagnostics. Whole-snapshot integrity failures retain previous-good/default-deny, while unresolved DNS rules are quarantined to deny and sibling rules remain active.",
			"reasons", reasons,
		)
	case had && !now:
		slog.Info("userspace: policy content fail-closed diagnostics cleared")
	}
}

// recordZoneIDCollisionsLocked stores the snapshot builder's zone-quarantine
// diagnostics and fires a one-shot operator alarm on a transition (per the
// logging rules — NOT per apply). Collision and reserved-name quarantines occur
// only on the LENIENT path; strict commit rejects both. The builder excludes
// each affected zone and unzones its interfaces, preserving default-deny
// behavior without merging zones or letting a real zone shadow a Junos
// sentinel. Zone isolation remains degraded until the invalid zone is renamed.
func (m *Manager) recordZoneIDCollisionsLocked(collisions []ZoneIDCollision) {
	had := len(m.lastZoneIDCollisions) > 0
	msgs := make([]string, 0, len(collisions))
	for _, c := range collisions {
		msgs = append(msgs, c.String())
	}
	now := len(msgs) > 0
	m.lastZoneIDCollisions = msgs
	switch {
	case now && !had:
		slog.Error(
			"userspace: security-zone quarantine — colliding and reserved-name zones are excluded from the dataplane and their interfaces unzoned; rename the invalid zone to restore zone isolation.",
			"collisions", msgs,
		)
	case had && !now:
		slog.Info("userspace: security-zone quarantine cleared; all configured zones install")
	}
}

func copyPolicySchedulerActiveState(activeState map[string]bool) map[string]bool {
	if activeState == nil {
		return nil
	}
	out := make(map[string]bool, len(activeState))
	for name, active := range activeState {
		out[name] = active
	}
	return out
}

func (m *Manager) policySchedulerActiveStateSnapshot() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyPolicySchedulerActiveState(m.policySchedulerActive)
}

func (m *Manager) policySchedulerAppliedStateAndFailClosedSnapshot() (map[string]bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyPolicySchedulerActiveState(m.policySchedulerActive), m.policySchedulerAppliedFailClosed
}

func (m *Manager) policySchedulerDesiredStateAndFailClosedSnapshot() (map[string]bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.policySchedulerDesiredSet {
		// Preserve direct-Compile behavior for callers without the daemon's
		// pre-apply staging step by reusing the last helper-accepted pair.
		return copyPolicySchedulerActiveState(m.policySchedulerActive), m.policySchedulerAppliedFailClosed
	}
	return copyPolicySchedulerActiveState(m.policySchedulerDesired), m.policySchedulerDesiredFailClosed
}

// commitPolicySchedulerActiveStateLocked advances the applied/show scheduler
// view only after the snapshot carrying this state has landed in the helper.
// Callers hold m.mu. Keeping this separate from the desired/build cache is
// what prevents a failed publication from making show surfaces claim a state
// the dataplane never accepted.
func (m *Manager) commitPolicySchedulerActiveStateLocked(activeState map[string]bool, failClosed bool) {
	m.policySchedulerActive = copyPolicySchedulerActiveState(activeState)
	m.policySchedulerAppliedFailClosed = failClosed
}

func (m *Manager) commitPolicySchedulerActiveStateFromSnapshotLocked(snap *ConfigSnapshot) {
	if snap == nil || !snap.schedulerActiveStateSet {
		return
	}
	m.commitPolicySchedulerActiveStateLocked(snap.schedulerActiveState, snap.schedulerFailClosed)
}

// PolicySchedulerAppliedStateAndFailClosed returns a copy of the last
// helper-accepted scheduler map and its fail-closed latch (#17837). Both
// values advance together only when the snapshot carrying them is accepted.
func (m *Manager) PolicySchedulerAppliedStateAndFailClosed() (map[string]bool, bool) {
	return m.policySchedulerAppliedStateAndFailClosedSnapshot()
}

// PolicySchedulerActiveState returns a copy of the daemon-maintained
// per-scheduler active-state map (scheduler name -> currently active).
// Read-only show surfaces (#3062 CLI/gRPC policy detail) consult it via
// PolicyInactive to render runtime scheduler-driven policy state without
// recomputing wall-clock schedule windows. A nil result means no
// scheduler-state snapshot has been applied yet.
func (m *Manager) PolicySchedulerActiveState() map[string]bool {
	return m.policySchedulerActiveStateSnapshot()
}

// SetPolicySchedulerActiveState stages the active-state map for the next
// snapshot with the normal scheduler disposition.
func (m *Manager) SetPolicySchedulerActiveState(activeState map[string]bool) {
	m.SetPolicySchedulerActiveStateWithLatch(activeState, false)
}

// SetPolicySchedulerActiveStateWithLatch stages both scheduler inputs for the
// next full snapshot build or partial republish. The latch is build input, not
// an applied/show view, and advances only with the accepted snapshot.
func (m *Manager) SetPolicySchedulerActiveStateWithLatch(activeState map[string]bool, failClosed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policySchedulerDesired = copyPolicySchedulerActiveState(activeState)
	m.policySchedulerDesiredSet = true
	m.policySchedulerDesiredFailClosed = failClosed
}

// PublishedSnapshotTailError reports a post-publish reconciliation failure.
// The snapshot named by the error is already enforced by the helper.
type PublishedSnapshotTailError struct {
	generation uint64
	stage      string
	err        error
}

func (e *PublishedSnapshotTailError) Error() string {
	return fmt.Sprintf("userspace: snapshot generation %d is already enforced; post-publish %s reconciliation failed: %v",
		e.generation, e.stage, e.err)
}

func (e *PublishedSnapshotTailError) Unwrap() error { return e.err }

// SetRethRecoveryExclusions forwards daemon-owned prior member identities to
// the shared compiler. The set is copied there and retained across retries
// until the daemon publishes a later apply's updated record.
func SetRethRecoveryExclusions(m *Manager, names map[string]struct{}) {
	if m != nil && m.bpfShim != nil {
		dataplane.SetRethRecoveryExclusions(m.bpfShim, names)
	}
}

func (m *Manager) Compile(cfg *config.Config) (*dataplane.CompileResult, error) {
	// #15919: a clustered snapshot built before the daemon wires the RG
	// provider carries no ownership evidence for its RG>0 connected
	// rows. Refuse the build (the apply path retains the prior state)
	// rather than publish rows the predicate had to guess at. The
	// daemon wires the provider at dataplane construction, before the
	// first apply, so this fires only for builds that bypass that
	// wiring (early boot applies, racing refresh publishes).
	if !m.RGProviderWiredFor(cfg) {
		return nil, errRGProviderNotWired
	}
	// #7079: XDP link-pin removal belongs inside CompileUserspaceShim, after
	// CompileConfig's pure validation and immediately before attach. The former
	// pre-call location deleted pins even for configs rejected by validation.
	caps := deriveUserspaceCapabilities(cfg)
	// Userspace mode always attaches the retained XDP shim. The shim
	// redirects to XSK when ctrl=1; when ctrl=0 it only passes proven
	// local/control traffic to the kernel and drops transit. Do not swap to
	// xdp_main_prog for unsupported capabilities or failed XSK liveness: the
	// userspace runtime must not require the legacy main XDP pipeline.
	m.bpfShim.SelectUserspaceXDPShimEntryProgram()

	ucfg := deriveUserspaceConfig(cfg)
	activeState, schedulerFailClosed := m.policySchedulerDesiredStateAndFailClosedSnapshot()
	snapshotPreflightDone := false
	preflightSnapshot := func(preflight *dataplane.CompileResult) error {
		var natCounterIDs map[string]uint32
		if preflight != nil {
			natCounterIDs = preflight.NATCounterIDs
		}
		// This pass is only a validation pass: Phase 2 may create a VLAN whose
		// live ifindex is needed by interface and tunnel rows. Required protocol
		// gates are also checked here when a manager-owned helper answers a fresh
		// status request, so a known incompatible helper is disarmed before host
		// mutation. Without a response there is no current helper version to
		// decide against; do not trust stale cached status. Starting or replacing
		// the helper here would change process/BPF state even if Phase 2 later
		// fails, so the existing post-start gate remains authoritative for that
		// otherwise-unknowable case.
		preflightSnapshot, err := buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(
			cfg, ucfg, 0, 0, activeState,
			m.routeOverlaySnapshot(), m.feedSnapshotOverlay(), natCounterIDs, schedulerFailClosed, m.rgPrimaryNow(),
		)
		if err != nil {
			return fmt.Errorf("userspace: build config snapshot: %w", err)
		}
		m.mu.Lock()
		var protocolErr error
		if m.proc != nil && m.proc.Process != nil &&
			m.lastStatus.ConfigSnapshotProtocolVersion != ProtocolVersion {
			var status ProcessStatus
			if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
				m.recordHelperStatusLocked(&status)
				protocolErr = m.ensureRequiredSnapshotProtocolLocked(preflightSnapshot)
			}
		}
		if protocolErr != nil {
			m.ensureStatusLoopLocked()
			if disarmErr := m.disarmSnapshotProtocolFailureLocked(protocolErr); disarmErr != nil {
				protocolErr = errors.Join(protocolErr, disarmErr)
			}
		}
		m.mu.Unlock()
		if protocolErr != nil {
			return protocolErr
		}
		m.journalBeforeCompileAttach(preflightSnapshot)
		snapshotPreflightDone = true
		return nil
	}

	var result *dataplane.CompileResult
	var err error
	if m.compileUserspaceShimHook != nil {
		result, err = m.compileUserspaceShimHook(cfg, preflightSnapshot)
	} else {
		result, err = m.bpfShim.CompileUserspaceShim(cfg, preflightSnapshot)
	}
	if err != nil {
		m.mu.Lock()
		m.hostDivergenceEpoch++
		m.mu.Unlock()
		return nil, err
	}
	if !snapshotPreflightDone {
		m.mu.Lock()
		m.hostDivergenceEpoch++
		err := m.recordPrePublishHostDivergence(result, fmt.Errorf("userspace: compiler did not run config snapshot preflight"))
		m.mu.Unlock()
		return nil, err
	}
	// #19110 F4: the attach pass just ran; recompute which RETH data members
	// it left in unintended generic XDP mode (a takeover-readiness reason).
	m.refreshGenericDataMembers(cfg)

	// Capture the authority callback without invoking it under m.mu. The daemon
	// owns the S4 snapshot and may need its own locks while producing wire epochs
	// and P-MECH rows; the manager lock only protects callback replacement.
	m.mu.Lock()
	epochProvider := m.captureEpochProvider
	m.mu.Unlock()
	partialEpoch := m.partialUpdateEpoch.Load()
	// Rebuild from post-compile host state and the actual CompileResult. A new
	// VLAN may have been absent during preflight, and its tunnel endpoint must
	// not be lost just because the validation snapshot lacked a live ifindex.
	snap, err := buildSnapshotWithSchedulerStateAndNATCountersAndFailClosedProvider(
		cfg, ucfg, m.bumpGeneration(), m.readFIBGeneration(), activeState,
		m.routeOverlaySnapshot(), m.feedSnapshotOverlay(), result.NATCounterIDs, schedulerFailClosed, m.rgPrimaryNow(),
	)
	if err != nil {
		m.mu.Lock()
		m.hostDivergenceEpoch++
		err = m.recordPrePublishHostDivergence(result, fmt.Errorf("userspace: build config snapshot: %w", err))
		m.mu.Unlock()
		return nil, err
	}
	m.reconcileNICJournalAfterCompile(snap)
	stampCaptureAuthority(snap, epochProvider)
	snap.partialUpdateEpoch = partialEpoch
	// The daemon stages provenance immediately before this Compile call, while
	// holding its apply semaphore. Copy it onto this exact snapshot and consume
	// the manager staging slot so a later partial republish cannot inherit a
	// single-use commit's ancestry or rebinds.
	m.mu.Lock()
	ancestry, rebinds := m.takeStagedRenameMetadataLocked()
	replayInFlight := m.deferredReplayInFlight
	m.deferredReplayInFlight = false
	snap.PolicyRenameAncestry = append([]PolicyRenameAncestry(nil), ancestry...)
	snap.PolicySessionRebinds = append([]PolicySessionRebind(nil), rebinds...)
	snap.ColdPathSampleMask = m.coldPathSampleMask
	if m.lastGeoIP != nil {
		snap.GeoIP = m.lastGeoIP
	}
	m.mergeCachedEVPNIntoSnapshotLocked(snap)
	m.mergeCachedMPLSIntoSnapshotLocked(snap)
	// HARDENING (#15742/#15937/#19349): set the authorized-clear markers on
	// THIS full build when it empties policies, zones, or interfaces, and
	// re-affirm full-build provenance. Only full Compile marks (partials
	// clone the retained snapshot; the send site spends all three markers
	// after the send, and the metadata strip clears them along with
	// fullBuild, so clones never inherit any authorization).
	// The expected-count stamp is deliberately NOT committed here: it
	// moves ONLY once the helper provably holds the build (below), so a
	// refused Compile cannot poison partials sized for the retained set.
	snap.ClearPolicies = len(snap.Policies) == 0
	snap.ClearZones = len(snap.Zones) == 0
	snap.ClearInterfaces = len(snap.Interfaces) == 0
	snap.clearPoliciesAuthorized = snap.ClearPolicies
	snap.clearZonesAuthorized = snap.ClearZones
	snap.clearInterfacesAuthorized = snap.ClearInterfaces
	snap.fullBuild = true
	snap.hostDivergenceEpoch = m.hostDivergenceEpoch
	m.mu.Unlock()
	compiled, applyErr := m.applyCompiledSnapshot(cfg, result, snap, ucfg, caps)
	// #15937 round-5: no stamp commit here. Acceptance accounting lives
	// at the single send-site choke (requestApplySnapshotPreparedLocked
	// commits for fullBuild snapshots on a nil round trip), which also
	// covers tail-error accepts (the apply landed before the tail
	// failed) and every alternate first-acceptance publisher. Committing
	// here as well would double-own the invariant.
	if replayInFlight {
		m.mu.Lock()
		if applyErr == nil {
			m.clearDeferredReplayMetadataLocked()
		} else {
			// Keep the exact accepted attempt cached so the debt retry can
			// restage it after a transient replay failure.
			m.deferredReplayInFlight = false
		}
		m.mu.Unlock()
	}
	if applyErr == nil {
		m.reconcileConfiguredStaticKernelNeighbors(cfg, snap.Interfaces)
	}
	return compiled, applyErr
}

// recordPrePublishHostDivergence retains host-mutation evidence on bpfShim and
// annotates err when a post-shim apply step fails before helper acceptance
// (#20461).
func (m *Manager) recordPrePublishHostDivergence(result *dataplane.CompileResult, err error) error {
	if m == nil || m.bpfShim == nil {
		return err
	}
	return m.bpfShim.RecordPostCompileHostDivergence(result, err)
}

// commitHostDivergenceIfCurrentLocked clears retained host divergence only when
// a full-build snapshot at or newer than m.hostDivergenceEpoch converges on the
// helper. Caller holds m.mu (#20461).
func (m *Manager) commitHostDivergenceIfCurrentLocked(snap *ConfigSnapshot) {
	if m == nil || m.bpfShim == nil || snap == nil || !snap.fullBuild {
		return
	}
	if snap.hostDivergenceEpoch >= m.hostDivergenceEpoch {
		m.bpfShim.CommitHostDivergenceConverged()
	}
}

// applyCompiledSnapshot is everything Compile does after the XDP shim is
// attached and the snapshot is built: publish the snapshot to the running Rust
// helper (or defer it during XSK startup), advance the retained authority, and
// only THEN reconcile the kernel attachment set.
//
// #5485 — WHY THE DETACH LIVES HERE AND NOT AT THE TOP OF THE APPLY.
// syncInterfaceAttachments detaches XDP and TC from every ifindex the NEW
// snapshot no longer lists as an adjudicated ingress. It used to run BEFORE
// this critical section, i.e. before the helper had accepted anything, so every
// failure between it and a successful apply_snapshot left the KERNEL on the new
// interface set while m.lastSnapshot — the authority the fail-closed comments
// promise is "retained" — was still the OLD one.
//
// That divergence is a policy BYPASS, not just an outage — bounded, not
// open-ended, under the armed forward fence (#10302). Both pre-publish
// failure modes drive the shim to ctrl.Enabled=0 (programBootstrapMapsLocked
// programs it disabled; publishPreparedSnapshotFailClosedLocked disables it on the
// same-plan path), and a disabled ctrl makes the shim DROP transit —
// degraded_ctrl_disabled_action runs before the ingress-map test in
// userspace-xdp/src/lib.rs, so an interface that still carries the shim is
// still fail-closed. An interface that has been DETACHED is not: it has no
// XDP program at all, so its traffic goes straight into the Linux stack
// while the daemon reports the previous-good snapshot as retained — and
// until the fence reassert (XDP-link event, 1s tick backstop) drops the
// now-untracked link from the pinhole, that traffic still forwards. (This
// paragraph used to end "with ip_forward=1 its traffic goes straight into
// the Linux stack, unadjudicated by xpf": the fence closes the unbounded
// tail, leaving a stale-pinhole window measured in reassert lag.)
//
// Deferring the detach to the acceptance points creates the mirror-image
// transient — attached shim, interface already gone from the applied snapshot.
// The OLD argument that followed ("harmless in BOTH ctrl states ... identical
// to having no program ... can only be as permissive as the detach it
// replaces, never more") is INVERTED under the fence, and this paragraph is
// its re-derivation (#10642). The shim behavior is unchanged: an ifindex
// absent from userspace_ingress_ifaces still takes cpumap_or_pass, and a
// still-disabled ctrl still drops transit. What changed is the COMPARISON.
// The attached link is still a tracked XDP link, so it is still in the
// fence pinhole and the passed traffic still forwards; a fully detached
// link is untracked, so after reassert its traffic is fence-DROPPED. The
// mirror transient is therefore strictly MORE permissive than the detach
// it replaces — the reverse of the old claim. The ordering stands anyway,
// on narrower grounds: it keeps the retained authority truthful through
// the window (the kernel never runs a NEW interface set under an OLD
// snapshot), it avoids flapping the pinhole on applies that then fail,
// and it bounds the unadjudicated-forward window to the intra-apply
// transient plus one pinhole reassert lag instead of leaving it open.
//
// #8279: "An ifindex absent from userspace_ingress_ifaces takes
// cpumap_or_pass" is true of the ENABLED parse path after the gate was moved
// ahead of parsing. A disabled ctrl intentionally has a different disposition:
// #13632 adds the same authority check before parsing but drops an unadjudicated
// packet, because passing attached transit to the kernel while the helper is
// disabled would bypass policy. The early check makes that DROP independent of
// the raw-L3 packet's source octets; they are never parsed or used to grant the
// local/control exemption on an ifindex this shim does not adjudicate.
//
// Nor does the gate solve a raw-L3 netdev that IS in the ingress set. Both
// attach cases are closed at the source instead: compileZones refuses to put a
// netdev into pendingXDP unless its link-layer type is Ethernet
// (netdevCarriesEthernetFraming, pkg/dataplane/netdev_framing_8279.go), so the
// shim is never attached to one and neither raw-L3 path can be reached. The
// refusal is recorded as an UnarmedSurface with StillForwarding set — the
// netdev is UP, zoned and unshimmed, a blackholed zone member under the armed
// fence (the fence drops transit from never-pinholed links), and that gap is
// reported rather than traded away silently.
//
// The ATTACH half stays before the publish deliberately: the helper cannot bind
// an AF_XDP socket to an interface with no shim, so staging it later is not
// possible, and its failure mode is an extra fail-closed drop on an interface
// xpf was in the middle of claiming — not a bypass.
func (m *Manager) applyCompiledSnapshot(
	cfg *config.Config,
	result *dataplane.CompileResult,
	snap *ConfigSnapshot,
	ucfg config.UserspaceConfig,
	caps UserspaceCapabilities,
) (compiled *dataplane.CompileResult, retErr error) {
	if err := validateSnapshotL2FiltersRepresentable20535(snap); err != nil {
		m.mu.Lock()
		m.hostDivergenceEpoch++
		err = m.recordPrePublishHostDivergence(result, err)
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prevLastSnapshot := m.lastSnapshot
	publishedToHelper := false
	// Registered AFTER defer m.mu.Unlock() so LIFO runs while m.mu is still held (#20461).
	defer func() {
		if retErr != nil && !publishedToHelper {
			if m.lastSnapshot == prevLastSnapshot {
				m.hostDivergenceEpoch++
			}
			retErr = m.recordPrePublishHostDivergence(result, retErr)
		} else if retErr == nil && result != nil && result.SnapshotPublishDeferred {
			// XSK startup deferred apply_snapshot; keep host divergence
			// retained (with m.hostDivergenceEpoch == snap.hostDivergenceEpoch)
			// until a full-build convergence boundary lands it (#20461).
			_ = m.recordPrePublishHostDivergence(result, nil)
		}
	}()
	// #9684: snap was built outside m.mu, so a partial update can have run after
	// it sampled its sections. Re-sample what that update may have moved, before
	// anything below reads the snapshot.
	resampled := m.resampleForCompileLocked(snap)
	if m.lastGeoIP != nil {
		snap.GeoIP = m.lastGeoIP
	}
	// #9824: snap was built outside m.mu, so at apply time its generation can
	// sit at-or-below what the helper may already hold (H): a partial can have
	// advanced the counters past it (the tick gate then never opens), a lost
	// tick publish can have installed past published, or a republish can have
	// landed unallocated m.generation+1 Go never booked. H <= m.generation+1:
	// every apply_snapshot offers a reserve-allocated generation or unallocated
	// m.generation+1. Offer strictly above H: m.generation += 2, then stamp.
	// The second increment is FOR the unallocated send the counter can't see —
	// minimal sufficient distance, not churn; +1 lands equality exactly when
	// such a send is outstanding. This closes below-water ALLOCATION (first
	// attempts admit; identical re-offers converge idempotently). Post-store
	// drift recovery is the follow-up's tick-side repair, not this boundary's
	// claim. Inline: bumpGeneration() takes m.mu, which the caller holds.
	// Exhaustion: within two of the ceiling the += 2 would wrap and offer
	// below H, and the reserve already saturated (it never wraps, so a
	// saturated snap is never fresh). Refuse the commit fail-closed instead:
	// previous-good stays retained AND published; a daemon restart (new
	// incarnation, H=0 on a fresh helper) recovers. Unreachable in practice
	// (2^64 allocations per incarnation); the guard exists so strictly-above
	// holds unconditionally, not probabilistically.
	if m.generation >= math.MaxUint64-1 {
		return result, fmt.Errorf("userspace: snapshot generation allocator exhausted (m.generation=%d); refusing to wrap (restart recovers)", m.generation)
	}
	m.generation += 2
	snap.Generation = m.generation
	// #3261: record whether this snapshot carries unrepresentable policy
	// content BEFORE the publish, so the diagnostic is captured even when the
	// helper rejects the snapshot (the publish path returns early on the
	// integrity error, before recordApplyResultLocked). The helper stays armed
	// for this class; the reject retains previous-good (or leaves the fresh-boot
	// default-deny), never fail-open.
	m.recordPolicyContentRejectionLocked(snap.Capabilities.PolicyContentRejected)
	// #3719: record + alarm any StableZoneID collision the builder quarantined
	// (lenient / HA-sync / pre-#3075-persisted path). The colliding zone was
	// already dropped from snap; this surfaces the degraded-isolation state.
	if m.deferWorkers {
		// Stamp the workerless contract before any pending-startup branch can
		// retain this snapshot; deferred MAC replays must never arm workers
		// early just because startup publication is also deferred.
		snap.DeferWorkers = true
	}
	if snap.DeferWorkers {
		// Cache the exact workerless compile attempt before any startup,
		// protocol, or publish branch can fail. The daemon may still run the
		// same-commit MAC replay after that transient error.
		m.rememberDeferredReplayMetadataLocked(snap)
	}
	m.recordZoneIDCollisionsLocked(snap.zoneIDCollisions)
	m.clusterHA = cfg != nil && cfg.Chassis.Cluster != nil
	m.seedHAGroupInventoryLocked(cfg)
	// Plan classification and the eventual digest/send must observe one interface
	// sample. Revalidation detaches snap.Interfaces before it compacts in place.
	m.prepareSnapshotForApply(snap)
	// #14333: revalidation moved an ifindex (a link materialized or was
	// recreated in the build->apply window), so the rebuilt rows may name
	// an ifindex Compile's shim attach never saw. Attach it now, before
	// publish — the helper cannot bind an AF_XDP socket to an unshimmed
	// interface, and the attach failure mode is fail-closed. This is the
	// same reconcile RefreshInterfaceRowsForLink runs (#14133); the
	// detach half stays at the post-acceptance syncInterfaceAttachments.
	m.consumeRevalidateAttachLocked(snap)
	prevPlanKey := snapshotBindingPlanKey(m.lastSnapshot)
	newPlanKey := snapshotBindingPlanKey(snap)
	pendingXSKStartup := m.proc != nil &&
		m.proc.Process != nil &&
		m.publishedSnapshot != 0 &&
		!m.xskLivenessProven &&
		!m.xskLivenessFailed
	samePlanRefresh := m.proc != nil &&
		m.proc.Process != nil &&
		prevPlanKey != "" &&
		prevPlanKey == newPlanKey
	publishedPlanChangedDuringStartup := pendingXSKStartup &&
		m.publishedPlanKey != "" &&
		m.publishedPlanKey != newPlanKey
	// #8899: the plan key cannot see the helper's PROCESS IDENTITY, so the
	// check above misses a config that changes only which binary runs, which
	// sockets it listens on, where it checkpoints, or how it polls. During the
	// startup window that meant the restart trigger could not fire and the
	// branch below returned apply-SUCCESS after recording the desired config as
	// running -- while the child kept its original argv and socket.
	//
	// `configEqual` is the predicate that already answers this correctly and is
	// what `ensureProcessLocked` consults on the normal path; this branch simply
	// never asked it. Consulting it here rather than widening the plan key keeps
	// each predicate answering the question it is named for: the plan key is
	// about the BINDING plan (workers, rings, interface and fabric topology),
	// and it is deliberately insensitive to things that must not churn it.
	processIdentityChangedDuringStartup :=
		processRestartRequiredDuringStartup(pendingXSKStartup, m.cfg, ucfg)
	stoppedRunningForRestart := false
	if publishedPlanChangedDuringStartup || processIdentityChangedDuringStartup {
		slog.Info(
			"userspace: restarting helper during XSK startup",
			"generation", snap.Generation,
			"fib_generation", snap.FIBGeneration,
			"binding_plan_changed", publishedPlanChangedDuringStartup,
			"process_identity_changed", processIdentityChangedDuringStartup,
		)
		// #8899: go through the PREFLIGHT wrapper rather than calling
		// stopLocked directly. `stopForNewGenerationLocked` validates the
		// incoming binary/socket/state-file paths BEFORE tearing the current
		// helper down and, on a bad path, returns
		// "refusing to restart ... previous generation left running".
		//
		// This mattered little while the only trigger here was a BINDING PLAN
		// change (workers, rings, topology — nothing the preflight inspects).
		// The process-identity trigger fires on exactly the paths it does
		// validate, so without the wrapper a mistyped `control-socket` would
		// kill the running helper and only then fail to start its replacement,
		// turning a rejected config into an outage. Keeping the old helper on a
		// bad config is the whole point of the preflight.
		if err := m.stopForNewGenerationLocked(ucfg); err != nil {
			return result, err
		}
		stoppedRunningForRestart = true
		pendingXSKStartup = false
		samePlanRefresh = false
	}
	// #1197 v4 (Codex code-review v3 #1+#2): rebuild listener
	// caches ONLY after a successful apply_snapshot. Doing it
	// here (before publish) leaves the listener thinking
	// userspace-dp has entries it doesn't if apply_snapshot fails.
	// Moved to the post-success path below (after line 343).
	if pendingXSKStartup {
		if err := m.ensureRequiredSnapshotProtocolLocked(snap); err != nil {
			if disarmErr := m.disarmSnapshotProtocolFailureLocked(err); disarmErr != nil {
				return result, errors.Join(err, disarmErr)
			}
			return result, err
		}
		if err := m.syncUserspaceClassifierMapsFailClosedLocked(snap); err != nil {
			return result, err
		}
		// #1928 (Codex review Q1): the deferred-publish resume path
		// (syncSnapshotLocked in process.go) never syncs HA state, so a
		// cluster->standalone reconfig that lands during the XSK-startup
		// deferral window would leave stale HA groups in the helper and
		// re-arm the HAInactive transit-drop gate. seedHAGroupInventoryLocked
		// already cleared m.haGroups for the non-cluster case above; clear the
		// helper side here too so the standalone state is consistent
		// regardless of which apply path runs. (Idempotent empty update.)
		if !m.clusterHA {
			if err := m.clearHelperHAStateWithDebtEnsureRetryLocked(); err != nil {
				// Debt recorded — the status poll retries the clear until it
				// succeeds; still surface the error so the apply fails closed.
				// #5873: this deferred-publish resume path returns without
				// reaching the ensureStatusLoopLocked() call on the normal apply
				// path, so the WithDebtEnsureRetry wrapper starts the loop (the
				// debt's only retry consumer) before this failure propagates —
				// otherwise the failed clear would orphan the debt with no worker
				// to retry it. The pendingXSKStartup precondition guarantees
				// m.proc != nil, so the loop can actually run.
				return result, fmt.Errorf("clear userspace HA state (deferred startup): %w", err)
			}
		}
		m.pendingFullSnapshotMetadata = true
		m.lastSnapshot = snap
		m.publishBindingIfindexViewLocked()
		// #9637-D1/F1-B: this success did NOT publish (pendingXSKStartup) — mark
		// it so freshness gates (daemon hostInboundDataplaneFresh, fed via
		// ApplyResultFromCompileResult below and through ApplyResult) treat this
		// generation as not-running until the status loop lands the publish. The
		// normal tail below publishes synchronously and leaves this bit false.
		if result != nil {
			result.SnapshotPublishDeferred = true
		}
		// #5485: the retained authority is now the NEW snapshot, and the
		// classifier maps above already dropped the obsolete ifindexes from
		// userspace_ingress_ifaces, so the kernel attachment set may follow.
		// The publish is deferred, not skipped — this branch still returns nil
		// and its snapshot is what every later reader enforces.
		detachErr := m.syncInterfaceAttachments(result, snap)
		m.noteDetachDebtLocked(result, detachErr)
		m.cfg = ucfg
		m.publishHAWatchdogSnapshotLocked()
		m.recordApplyResultLocked(dataplane.ApplyResultFromCompileResult(result), caps, snap.Generation)
		slog.Info(
			"userspace: deferring snapshot publish during XSK startup",
			"generation", snap.Generation,
			"fib_generation", snap.FIBGeneration,
			"same_plan", samePlanRefresh,
		)
		return result, nil
	}
	if samePlanRefresh {
		if err := m.syncUserspaceClassifierMapsFailClosedLocked(snap); err != nil {
			return result, err
		}
	} else {
		if err := m.programBootstrapMapsLocked(snap, ucfg); err != nil {
			if stoppedRunningForRestart && m.proc == nil {
				m.bringUpBootstrapMapsDirty = true
				m.armBringUpRetryLocked(err)
			}
			return result, err
		}
	}
	if err := m.ensureProcessLocked(ucfg); err != nil {
		if !samePlanRefresh && m.proc == nil {
			m.bringUpBootstrapMapsDirty = true
		}
		if stoppedRunningForRestart && m.proc == nil {
			m.armBringUpRetryLocked(err)
		}
		return result, err
	}
	if !samePlanRefresh {
		m.bringUpBootstrapMapsDirty = false
	}
	if err := m.ensureRequiredSnapshotProtocolLocked(snap); err != nil {
		// The startup restart branch above may have torn the status loop down
		// (stopForNewGenerationLocked → stopLocked) and this return never
		// reaches the normal ensureStatusLoopLocked() call — with pre-existing
		// retry debt the manager would sit loop-dead (helper alive) until the
		// next operator apply. Idempotent when the loop already runs.
		m.ensureStatusLoopLocked()
		return result, m.disarmSnapshotProtocolFailClosedLocked(snap, err, samePlanRefresh)
	}
	var status ProcessStatus
	if err := m.disarmBeforeUnsupportedPublishLocked(snap); err != nil {
		return result, err
	}
	// #1197 v5 (Codex code-review v4 #2): apply_snapshot must
	// send publishable-only neighbors to match the
	// update_neighbors path. Otherwise Rust's full-snapshot
	// build accepts state="none" entries Go's predicate rejects,
	// and Go can't track removal of those entries via the index.
	publishSnap := *snap
	publishSnap.Neighbors = filterPublishableNeighbors(snap.Neighbors)
	// #15955: hash the final publish snapshot once, before the send, and
	// thread it into the send site so the digest stamp reuses it. Between
	// here and the wire nothing mutates publishSnap's hashed content
	// (publishPreparedSnapshot* only fails closed on error), so the same
	// hash is the post-publish lastSnapshotHash below (postPublishHash
	// recomputes only when the ClearPolicies marker, which is not
	// hash-zeroed, was in force and got spent by the send). This
	// publisher has no earlier dedup hash (applyCompiledSnapshot always
	// sends), so the saving here is stamp+post (2 hashes → 1).
	publishHash, publishHashOK := snapshotContentHash(&publishSnap)
	preSendClear := snapshotHasClearMarker(&publishSnap)
	// #4959: on the samePlanRefresh path the classifier BPF maps were already
	// mutated IN PLACE above (syncUserspaceClassifierMapsFailClosedLocked) with
	// ctrl still enabled; publishPreparedSnapshotFailClosedLocked disables ctrl if this
	// publish is rejected so the maps can never run a generation ahead of the
	// applied Rust snapshot (fail-open). The bootstrap path already set
	// ctrl.Enabled=0, so it needs no extra fail-closed.
	if err := m.publishPreparedSnapshotPrehashedLocked(&publishSnap, &status, samePlanRefresh, publishHash, publishHashOK); err != nil {
		return result, err
	}
	publishedToHelper = true
	// apply_snapshot succeeded, so the scheduler state carried by this full
	// snapshot is now the state the helper enforces. Keep the applied/show cache
	// behind every pre-publish failure and advance it only at this boundary.
	m.commitPolicySchedulerActiveStateFromSnapshotLocked(snap)
	m.logWgEndpointSetTransitionLocked(&publishSnap, "apply")
	// #9520: a content-conflict republish moves the snapshot to a fresh generation.
	m.adoptPublishedGenerationLocked(snap, publishSnap.Generation)
	spendClearMarkers(snap)
	m.lastSnapshot = snap
	m.publishBindingIfindexViewLocked()
	// #5485: apply_snapshot landed and the retained authority has advanced, so
	// the obsolete XDP/TC attachments may now be reconciled away. Placed
	// immediately after the acceptance rather than at the tail of this function
	// so the later status/HA/forwarding steps — every one of which can fail
	// AFTER the snapshot is already the authority — cannot strand a stale
	// attachment for an interface the applied snapshot no longer adjudicates.
	detachErr := m.syncInterfaceAttachments(result, snap)
	m.noteDetachDebtLocked(result, detachErr)
	// #1197 v4: apply_snapshot succeeded — userspace-dp has the
	// new neighbors. NOW rebuild listener caches; before this
	// point the index would shadow events for entries the
	// dataplane hadn't accepted.
	m.rebuildNeighborIndex()
	m.rebuildMonitoredIfindexes()
	m.pendingFullSnapshotMetadata = false
	m.publishedSnapshot = snap.Generation
	m.noteSnapshotGeoIPAckedLocked(publishSnap.GeoIP)
	m.replayPendingForwardingGroupsLocked()
	m.publishXSKLivenessProvenLocked()
	m.publishedPlanKey = snapshotBindingPlanKey(&publishSnap)
	// #2079: this full apply_snapshot succeeded — record the applied
	// (config, generation) for the NAT pool-utilization-alarm monitor.
	m.markAppliedSnapshotLocked()
	if h, ok := postPublishHash(&publishSnap, publishHash, publishHashOK, preSendClear); ok {
		m.lastSnapshotHash = h
	}
	// #9684: the helper now holds exactly the sections re-sampled above.
	m.resolvePartialOutcomesLocked(resampled)
	// The helper accepted this generation; retain the accepted authority and
	// start its retry consumer before any fallible post-publish reconciliation.
	m.cfg = ucfg
	m.publishHAWatchdogSnapshotLocked()
	m.recordApplyResultLocked(dataplane.ApplyResultFromCompileResult(result), caps, snap.Generation)
	m.ensureStatusLoopLocked()
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return result, &PublishedSnapshotTailError{
			generation: snap.Generation,
			stage:      "helper status sync",
			err:        fmt.Errorf("sync helper status: %w", err),
		}
	}
	// #1928: HA group state must only be replayed/published for chassis-cluster
	// members. The rg_active map is a fixed-size ARRAY (16 entries, keys 0-15)
	// so it is ALWAYS fully populated — even on a standalone firewall with no
	// redundancy groups, where every entry is inactive. On standalone the old
	// unconditional refreshHAStateFromMapsLocked() therefore fabricated 16
	// inactive HA groups and shipped them to the helper; the helper's per-packet
	// HA gate (enforce_ha_resolution_snapshot) then treats every transit
	// ForwardCandidate as HAInactive (owner_rg_id<=0 && !ha_state.is_empty())
	// and drops it — a total transit forwarding outage on non-cluster nodes. The
	// periodic status poll already guards the refresh with m.clusterHA (see
	// process.go); the startup path must match.
	if m.clusterHA {
		if err := m.refreshHAStateFromMapsLocked(); err != nil {
			return result, &PublishedSnapshotTailError{
				generation: snap.Generation,
				stage:      "HA map refresh",
				err:        fmt.Errorf("replay userspace HA state from maps: %w", err),
			}
		}
		if err := m.syncHAStateLocked(); err != nil {
			return result, &PublishedSnapshotTailError{
				generation: snap.Generation,
				stage:      "HA state publish",
				err:        fmt.Errorf("publish userspace HA state: %w", err),
			}
		}
		m.replayStandbyNeighborsLocked()
	} else {
		m.clearStandbyNeighborsCacheLocked()
		if err := m.clearHelperHAStateWithDebtEnsureRetryLocked(); err != nil {
			// Non-cluster node: ensure neither the manager nor the helper retains
			// HA groups. seedHAGroupInventoryLocked already cleared m.haGroups
			// above; this also clears any groups a prior clustered apply pushed to
			// the helper (cluster->standalone live reconfig), which would otherwise
			// keep the HAInactive transit-drop gate armed (Codex review #1928 Q3).
			// On failure a retry debt is recorded (#5487); the status loop was
			// started immediately after this snapshot was accepted, so it can
			// reconcile the helper's HA state.
			return result, &PublishedSnapshotTailError{
				generation: snap.Generation,
				stage:      "standalone HA clear",
				err:        fmt.Errorf("clear userspace HA state: %w", err),
			}
		}
	}
	if err := m.syncDesiredForwardingStateLocked(); err != nil {
		return result, &PublishedSnapshotTailError{
			generation: snap.Generation,
			stage:      "desired forwarding sync",
			err:        fmt.Errorf("sync userspace forwarding state: %w", err),
		}
	}
	return result, nil
}

// publishPreparedSnapshotFailClosedLocked sends apply_snapshot to the running helper and
// makes an in-place classifier-map refresh + helper publish one fail-closed
// transaction (#4959).
//
// When mapsMutatedInPlace is true the caller took the samePlanRefresh path: the
// ingress/local/interface-NAT classifier BPF maps were mutated IN PLACE to the
// new plan while the XDP shim's ctrl gate is still enabled. Returning a publish
// error while leaving ctrl enabled would run the shim against classifier maps a
// generation ahead of the snapshot the helper is actually enforcing — wrong
// kernel-pass vs XSK-redirect and wrong local-vs-interface-NAT ownership, a
// fail-OPEN security/availability mismatch instead of the intended
// previous-good retention.
//
// #7468 splits that response by ERROR CLASS, and an earlier revision of this
// comment is why it had to: it said the helper "keeps enforcing the
// previous-good snapshot" on a "helper-side validation failure, OR ANY
// TRANSPORT ERROR". The second half is false. controlRoundtripDeadline exists
// because a fixed 3s deadline "reported the apply FAILED while the dataplane
// had applied it live" — on a transport failure the helper's state is unknown,
// and it may be enforcing the NEW snapshot. The uniform ctrl-disable was
// correct precisely because it never relied on that sentence.
//
//   - PRE-TEARDOWN IN-BAND REFUSAL (errHelperRejected): the helper decoded the
//     request, ran its non-mutating integrity preflight and answered
//     {"ok":false}. Only this class proves the helper state is unchanged by the
//     request. That is not necessarily "the helper holds m.lastSnapshot": after
//     a republish whose response was lost, it holds that republish (#9520).
//     Rolling the maps back to m.lastSnapshot is safe for a separate reason:
//     every republish path copies m.lastSnapshot's classifier plan and changes
//     only routes, scheduler bits or DeferWorkers. The maps are rolled BACK to
//     m.lastSnapshot, which restores the exact plan the retained snapshot
//     expects, so ctrl stays enabled and there is no window in which neither
//     snapshot forwards transit (#6707 acceptance criterion 1). If the rollback
//     itself fails the ctrl-disable is the fallback.
//   - ANY OTHER ERROR, including the #10702 post-teardown refusal: helper state
//     is unknown/down, so disable ctrl (failClosedUserspaceCtrlMapLocked) and
//     drop transit to the kernel-only fail-closed posture. Retain the attempted
//     snapshot as retry debt (#9642: adopted as m.lastSnapshot below with
//     publishedSnapshot held back) and let the status tick republish it — no
//     operator commit needed — while snapshotRetryDebtLocked holds ctrl disabled
//     until a full apply succeeds.
//
// When mapsMutatedInPlace is false the caller took the full bootstrap path,
// which already programmed ctrl.Enabled=0 before this publish, so a publish
// error is already fail-closed and the error is returned unchanged.
func (m *Manager) publishPreparedSnapshotFailClosedLocked(
	publishSnap *ConfigSnapshot,
	status *ProcessStatus,
	mapsMutatedInPlace bool,
) error {
	return m.publishPreparedSnapshotInternalLocked(publishSnap, status, mapsMutatedInPlace, [32]byte{}, false, false)
}

// publishPreparedSnapshotPrehashedLocked is publishPreparedSnapshotFailClosedLocked
// for a publisher that already hashed publishSnap for its dedup compare
// (#15955): the hash is threaded into the send site so the digest stamp
// reuses it instead of recomputing. publishHash must describe publishSnap
// exactly as sent (post-filter, post-preparation, pre-send ClearPolicies).
// Callers that cannot prove that keep the plain wrapper.
func (m *Manager) publishPreparedSnapshotPrehashedLocked(
	publishSnap *ConfigSnapshot,
	status *ProcessStatus,
	mapsMutatedInPlace bool,
	publishHash [32]byte,
	publishHashOK bool,
) error {
	return m.publishPreparedSnapshotInternalLocked(publishSnap, status, mapsMutatedInPlace, publishHash, publishHashOK, true)
}

func (m *Manager) publishPreparedSnapshotInternalLocked(
	publishSnap *ConfigSnapshot,
	status *ProcessStatus,
	mapsMutatedInPlace bool,
	publishHash [32]byte,
	publishHashOK bool,
	prehashed bool,
) error {
	wasDebt := m.snapshotRetryDebtLocked()
	var err error
	if prehashed {
		err = m.requestApplySnapshotPrehashedLocked(publishSnap, status, publishHash, publishHashOK)
	} else {
		err = m.requestApplySnapshotPreparedLocked(publishSnap, status)
	}
	if err != nil {
		publishErr := fmt.Errorf("publish userspace snapshot: %w", err)
		// #7468: a rejected publish must never return with the manager lacking
		// a reconcile worker. On the samePlanRefresh path the loop is already
		// running and this is a no-op; on a FIRST apply the normal
		// ensureStatusLoopLocked() call is further down applyCompiledSnapshot,
		// past this return, so without it the manager is left inert — no status
		// tick, no classifier re-sync, no retry-debt consumer — with transit
		// dropped until the operator commits again. The loop cannot re-enable
		// ctrl behind a rejected first snapshot: the helper holds no snapshot,
		// so it reports no bindings, and status.enabled is
		// `!bindings.is_empty() && ...` (userspace-dp status.rs), which
		// resolveCtrlEnableLocked requires before it will arm.
		m.ensureStatusLoopLocked()
		if m.applySnapshotOutcomeUnknown && !errors.Is(err, errHelperRejected) &&
			!isKnownUnsentFailure(err) {
			// #9642: this attempt may have landed (unknown outcome) and the
			// classifier maps are already at the attempted plan — mutated in
			// place on the same-plan arm, freshly programmed on the bootstrap
			// arm — so the retained authority follows the maps. Refusals never
			// adopt (the helper provably kept its prior state; #7468/#9337 own
			// them, including over pre-existing debt). Deterministic-local
			// failures never adopt (helper provably received nothing;
			// revert-to-old converges). publishedSnapshot/hash/planKey stay
			// behind, so the tick's level-triggered gate republishes this.
			//
			// #10064: retain only what is NEW. A same-generation attempt —
			// the tick republishing the retained generation without a #9520
			// conflict retry (which mutates the generation in place) — is
			// already retained with its gate already open, and its only
			// delta from the authority is the speculative #9684 resample
			// every other resampling publisher (overlay, scheduler,
			// worker-arm) drops on failure. Retaining the copy would import
			// that speculation into the authority and rewrite m.cfg from it
			// (spurious #8899 restarts wherever the copy's Userspace
			// diverges, and a stale-identity writeback over a newer spawn
			// wherever spawn-NEW-then-publish-failure diverged them the
			// other way); the mark + recorder-stamped debt clock + open
			// gate + rate-limited statusLoop logging already cover the
			// retry. The HA obligation and the debt logs below still ride
			// the episode: the attempt is unpublished with unknown outcome
			// either way. Nil retained (first-apply convoy) always
			// retains. Compile attempts always advance (rebase +2), so
			// they always retain; conflict retries advance past retained,
			// so the possibly-landed retry generation is still consumed.
			debtGen := publishSnap.Generation
			if m.lastSnapshot == nil || publishSnap.Generation != m.lastSnapshot.Generation {
				// #10066: retain the process identity baseline before replacing
				// m.lastSnapshot. ensureProcessLocked writes m.cfg when it
				// spawns a new helper, so a later publish failure can leave the
				// live spawn record NEW while retained.Userspace is OLD.
				retained := m.lastSnapshot
				adopted := *publishSnap
				// A conflict retry changes only Generation from the tick's
				// retained copy. If that copy still carries retained.Userspace
				// while m.cfg no longer matches it, m.cfg describes the newer
				// spawned process and MUST NOT regress to the retained identity.
				// A Compile-differ carries a different Userspace identity and
				// still updates m.cfg. Compare with configEqual because this
				// invariant is about the helper spawn identity, not incidental
				// UserspaceConfig bookkeeping fields.
				adoptedRetainedIdentity := retained != nil &&
					configEqual(adopted.Userspace, retained.Userspace)
				spawnedIdentityDiverged := retained != nil &&
					!configEqual(m.cfg, retained.Userspace)
				if adopted.Generation <= m.publishedSnapshot {
					// A partial writeback overtook Compile's reserved generation
					// after the build (reserved pre-mu). Re-stamp ahead: content
					// is current (resampled under mu); only the number moves; the
					// digest re-stamps per send; the generation is fresh (#5134).
					m.generation++
					adopted.Generation = m.generation
				}
				m.adoptPublishedGenerationLocked(&adopted, adopted.Generation)
				m.lastSnapshot = &adopted
				m.publishBindingIfindexViewLocked()
				// The helper outcome is unknown: this retained full snapshot
				// may already have been consumed, but it may also be unsent.
				// Keep one-shot commit metadata available until a later
				// publication or status catch-up resolves the ambiguity.
				m.pendingFullSnapshotMetadata = true
				if !adoptedRetainedIdentity || !spawnedIdentityDiverged {
					m.cfg = adopted.Userspace
				}
				m.publishHAWatchdogSnapshotLocked()
				debtGen = adopted.Generation
			}
			if !m.clusterHA {
				// The Compile-tail standalone clear never ran; record the
				// obligation so the tick retries the idempotent clear (#5487
				// consumer) instead of stranding helper HA groups.
				m.pendingHAStateClear = true
			}
			if !wasDebt {
				// Transition: Warn once and baseline the repeat limiter. The
				// debt clock itself was stamped by the outcome recorder on the
				// mark-setting transition just above (covers every producer,
				// including conversions that never adopt).
				m.lastRetryDebtWarn = time.Now()
				slog.Warn("userspace: apply_snapshot outcome unknown; retained as retry debt",
					"generation", debtGen, "err", err)
			} else {
				slog.Debug("userspace: retry debt republish failed; debt persists",
					"generation", debtGen, "err", err)
			}
		}
		if mapsMutatedInPlace {
			return m.retainPreviousClassifierPlanLocked(publishSnap, publishErr)
		}
		return publishErr
	}
	// #6034: apply_snapshot returns the helper's current neighbor-replace
	// generation. Seed from that response before returning to Compile, which
	// exposes m.lastSnapshot (and therefore enables RegenerateNeighborSnapshot)
	// immediately afterward. Waiting for statusLoop's first 1s tick leaves a
	// window where a surviving helper can fence this manager's generation 1.
	if status != nil {
		m.seedNeighborReplaceGenerationLocked(status.ManagerNeighborGeneration)
	}
	return nil
}

// classifierPlanRetainable reports whether a rejected in-place publish may roll
// the classifier maps BACK to the retained snapshot instead of disabling ctrl.
//
// Pure, and separate from the action, because all four conjuncts are load
// bearing and each fails differently:
//
//   - mapsMutatedInPlace: on the bootstrap path the maps were never rewritten
//     to the new plan and ctrl is already 0, so there is nothing to roll back
//     and nothing to keep enabled.
//   - retained != nil: a first apply has no previous-good plan to restore. A
//     rollback against nil would clear the classifier maps and, with ctrl left
//     enabled, hand transit to the kernel — the fail-open this whole path
//     exists to prevent.
//   - errors.Is(cause, errHelperRejected): ONLY a pre-teardown in-band
//     integrity refusal proves the helper still holds THE SNAPSHOT IT HELD
//     BEFORE THE REQUEST. The #10702 post-teardown kind does not satisfy this
//     predicate: the old workers are gone, so rolling back maps would target
//     dead workers and leave the dataplane down.
//   - publishedGeneration == retained.Generation (and non-zero): the snapshot
//     the helper held before the request is m.publishedSnapshot, NOT
//     m.lastSnapshot. Everywhere those two move together the distinction is
//     invisible, which is why it went unnoticed — but the pendingXSKStartup
//     deferral in applyCompiledSnapshot advances m.lastSnapshot and RETURNS,
//     leaving the publish to syncSnapshotLocked. There m.lastSnapshot IS the
//     snapshot being published, so without this conjunct an in-band refusal
//     "rolls back" the classifier maps to the very plan the helper just
//     refused — a no-op dressed as a rollback — and then leaves ctrl ENABLED
//     because the rollback "succeeded". The shim keeps steering transit
//     against a plan the helper never accepted while the helper enforces the
//     previous-good one: the exact #4959 fail-open this path exists to
//     prevent (#9337). The same hole is reachable one commit later on the
//     ordinary Compile path — after a deferral, m.lastSnapshot is a
//     generation the helper never received either.
//
// Stating the conjunct as an equality against publishedGeneration rather than
// as "retained is not the refused snapshot" is deliberate: the latter is true
// of that second case and still wrong there, because being a DIFFERENT plan
// from the refused one does not make a plan the one the helper is enforcing.
func classifierPlanRetainable(
	mapsMutatedInPlace bool,
	retained *ConfigSnapshot,
	publishedGeneration uint64,
	cause error,
) bool {
	if !mapsMutatedInPlace || retained == nil {
		return false
	}
	// publishedGeneration == 0 means this Manager has published nothing, so the
	// helper holds no snapshot of ours and there is no enforced plan to match.
	// Spelled out rather than left to the equality because a zero-valued
	// ConfigSnapshot would otherwise satisfy it.
	if publishedGeneration == 0 || publishedGeneration != retained.Generation {
		return false
	}
	return errors.Is(cause, errHelperRejected)
}

// retainPreviousClassifierPlanLocked performs the #7468 atomic retain, or falls
// back to the #4959 ctrl-disable.
//
// cause is returned either way: the publish still failed and the caller must
// still fail the apply. What changes is whether transit keeps flowing on the
// snapshot the helper retained, or drops to kernel-only until the next tick.
func (m *Manager) retainPreviousClassifierPlanLocked(publishSnap *ConfigSnapshot, cause error) error {
	if !classifierPlanRetainable(true, m.lastSnapshot, m.publishedSnapshot, cause) {
		return m.failClosedUserspaceCtrlMapLocked(publishSnap, cause)
	}
	if err := m.syncUserspaceClassifierMapsLocked(m.lastSnapshot); err != nil {
		// The maps are now in an unknown mix of the two plans, which is
		// strictly worse than either. Disable ctrl and surface both errors —
		// the rollback failure is the actionable one.
		return m.failClosedUserspaceCtrlMapLocked(
			publishSnap,
			errors.Join(cause, fmt.Errorf("roll classifier maps back to the retained snapshot: %w", err)),
		)
	}
	slog.Warn(
		"userspace: helper refused the snapshot; classifier maps rolled back to the retained snapshot and transit continues on it",
		"retained_generation", m.lastSnapshot.Generation,
		"refused_generation", publishSnap.Generation,
		"err", cause,
	)
	return cause
}

// rebuildScheduledPolicySectionsLocked rebuilds the policy + address-book
// sections of a partial (non-Compile) republish under a scheduler active-state
// map and re-applies the StableZoneID zone quarantine's policy scrub so the
// rebuilt next.Policies stays consistent with the inherited, already-reduced
// next.Zones (#6480). It is the SHARED core of the two republish paths that
// rebuild policies without a full Compile — PublishRouteOverlaySnapshot
// (route-overlay) and UpdatePolicyScheduleState (scheduler-only) — so the
// quarantine re-application can never drift between them. It mutates next in
// place and must be called with m.mu held.
//
// activeState is the desired scheduler-state map to build the inactive bits
// from. It is passed explicitly by both callers and is committed to the
// applied/show cache only after the resulting snapshot lands successfully.
// #2049: the cached dynamic-address feed overlay is threaded through so a
// scheduler-state flip does not drop feed enforcement until the next full apply
// (m.mu is held, so read m.feedOverlay directly via cloneFeedOverlay rather
// than feedSnapshotOverlay(), which re-locks m.mu). A build error is returned
// wrapped; both callers retain the prior snapshot (fail-closed) and surface a
// retry.
func (m *Manager) rebuildScheduledPolicySectionsLocked(next *ConfigSnapshot, cfg *config.Config, activeState map[string]bool) error {
	return m.rebuildScheduledPolicySectionsWithLatchLocked(next, cfg, activeState, false)
}

func (m *Manager) rebuildScheduledPolicySectionsWithLatchLocked(next *ConfigSnapshot, cfg *config.Config, activeState map[string]bool, failClosed bool) error {
	// #6480 (config-skew fail-open guard): this helper rebuilds next.Policies
	// from cfg and scrubs them against cfg's StableZoneID quarantine set, but
	// next.Zones / next.Interfaces were inherited verbatim from m.lastSnapshot
	// (the APPLIED config). If cfg's zone generation differs from that applied
	// config, the scrub can drop a policy whose to/from zone is STILL a live
	// member of the inherited next.Zones — shipping a snapshot the Rust
	// UnresolvableZoneReference preflight ACCEPTS yet whose missing rule lets
	// traffic fall through to the inherited default policy (a fail-OPEN a full
	// Compile of cfg would instead render fail-closed by ALSO dropping the
	// quarantined zone and unzoning its interface). The route-overlay caller
	// already refuses this exact skew at its call site (routeOnlyPublishHybrid,
	// #5680); the scheduler-only caller (UpdatePolicyScheduleState) had no prior
	// guard, so enforce it HERE so BOTH partial-republish paths are protected.
	// routeOnlyPublishHybrid is parameterized on the applied config, so it doubles
	// as the general "cfg content-differs from applied" skew predicate. next.Config
	// was already set to cfg by both callers, so compare cfg against the INHERITED
	// snapshot's config (m.lastSnapshot.Config), NEVER next.Config (a cfg==cfg
	// tautology). On divergence retain the prior snapshot; the caller surfaces a
	// retry and the next tick reconverges once cfg's full apply lands
	// (m.lastSnapshot.Config == cfg) — the #3780 retry semantics already handle it.
	if m.lastSnapshot != nil && routeOnlyPublishHybrid(cfg, m.lastSnapshot.Config) {
		return fmt.Errorf("refusing scheduled-policy republish: cfg content differs from the inherited " +
			"snapshot; rebuilding only scheduler sections could publish a hybrid config (#6480)")
	}
	feedOverlay := cloneFeedOverlay(m.feedOverlay)
	// #2514 / #1606: build the rows and IDs once, then share the IDs with
	// scheduled-policy lowering. Errors retain the prior snapshot.
	books, nameToID, err := buildAddressBookTableWithFeeds(cfg, feedOverlay)
	if err != nil {
		return fmt.Errorf("policy snapshot rebuild for scheduler republish (address-book): %w", err)
	}
	policies, err := buildPolicySnapshotsWithAddressBookAndFailClosed(cfg, activeState, feedOverlay, nameToID, failClosed)
	if err != nil {
		return fmt.Errorf("policy snapshot rebuild for scheduler republish: %w", err)
	}
	// #6480: the raw builder re-introduces any policy referencing a
	// StableZoneID-quarantined zone (it has no knowledge of the quarantine),
	// while next.Zones was inherited already reduced by quarantineCollidingZones.
	// Re-establish the same zone-isolation invariant the full build guarantees
	// (builder.go) so no policy references a zone absent from next.Zones —
	// otherwise the Rust UnresolvableZoneReference preflight rejects the WHOLE
	// snapshot, and because the ip-monitoring actuator updates FRR BEFORE this
	// publish (daemon_ipmon.go) the kernel/FRR would sit on the new routes while
	// userspace keeps the old FIB with retries that cannot converge.
	policies = scrubPoliciesForQuarantinedZones(policies, quarantinedZoneNamesForConfig(cfg))
	next.Policies = policies
	// #3261 / #10688 / #12047: recompute refusal reasons and per-rule DNS
	// quarantine diagnostics from the scrubbed policies and refreshed
	// address-book rows before scheduler republish.
	// Keep operator-facing counts tied to the published snapshot.
	next.Summary.PolicyCount = len(policies)
	clearNonEmptySectionMarkers(next)
	next.AddressBooks = books
	invalidatePolicySnapshotIdentity(next)
	next.Capabilities.PolicyContentRejected = collectPolicyContentDiagnostics(policies)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectPolicyZoneRejections(policies, next.Zones)...)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectPolicyIdentityRejections(policies)...)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectAddressBookFamilyRejections(books)...)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectAddressBookCIDRMaskRejections(books)...)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectPolicyCIDRMaskRejections(policies)...)
	// #12507: next.Routes and next.BindlessSelectorRows describe this same cfg
	// (routeOnlyPublishHybrid above): inherited from its full build, or
	// rebuilt by a route-overlay publish, which still publishes every
	// helper-refused route. The cfg-derived route/selector refusals therefore
	// name exactly what this snapshot carries.
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectStaticRouteCIDRMaskRejections(cfg)...)
	next.Capabilities.PolicyContentRejected = append(next.Capabilities.PolicyContentRejected,
		collectBindlessSelectorCIDRMaskRejections(cfg)...)
	return nil
}

// UpdatePolicyScheduleState republishes the userspace policy snapshot with one
// coherent inactive-bit view. This shadows the embedded eBPF manager method;
// scheduled userspace policies must not update the policy_rules BPF map.
func (m *Manager) UpdatePolicyScheduleState(cfg *config.Config, activeState map[string]bool) error {
	return m.UpdatePolicyScheduleStateWithLatch(cfg, activeState, false)
}

// UpdatePolicyScheduleStateWithLatch republishes the scheduler's current map
// and its stale-republish latch disposition in the policy snapshot.
func (m *Manager) UpdatePolicyScheduleStateWithLatch(cfg *config.Config, activeState map[string]bool, failClosed bool) error {
	activeCopy := copyPolicySchedulerActiveState(activeState)

	m.mu.Lock()
	defer m.mu.Unlock()
	wasDebt := m.snapshotRetryDebtLocked()

	m.policySchedulerDesired = activeCopy
	m.policySchedulerDesiredSet = true
	m.policySchedulerDesiredFailClosed = failClosed
	if cfg == nil {
		if m.lastSnapshot == nil {
			// #3780: no snapshot ever published — nothing to
			// republish, and no live enforcement to go stale. The
			// next full apply publishes the initial state. Converged.
			return nil
		}
		cfg = m.lastSnapshot.Config
	}
	if cfg == nil || m.lastSnapshot == nil {
		return nil
	}
	if m.proc == nil || m.proc.Process == nil {
		// #16643: the helper is down, so nothing is enforced right now —
		// but the restart path replays m.lastSnapshot verbatim
		// (syncSnapshotLocked), so returning "converged" here would lose
		// this transition: the restarted helper would re-enforce the
		// stale inactive bits and later converged ticks only heartbeat.
		// Fold the desired scheduler sections into the retained snapshot
		// (without advancing published/applied bookkeeping — the helper
		// has not accepted it) so the restart replay carries the new
		// bits. The #3780 no-snapshot arm above still returns nil: with
		// no retained snapshot the next full apply publishes the staged
		// desired state.
		next, _ := m.cloneRetainedSnapshotLocked()
		next.Config = cfg
		next.schedulerActiveState = copyPolicySchedulerActiveState(activeCopy)
		next.schedulerActiveStateSet = true
		next.schedulerFailClosed = failClosed
		resampled := m.resampleUnresolvedSectionsLocked(&next) // #9684
		if err := m.rebuildScheduledPolicySectionsWithLatchLocked(&next, cfg, activeCopy, failClosed); err != nil {
			slog.Warn("userspace: retaining prior snapshot; scheduler transition could not be folded in while helper is down", "err", err)
			return fmt.Errorf("userspace: %w", err)
		}
		m.refreshCaptureAuthorityLocked(&next)
		m.recordPolicyContentRejectionLocked(next.Capabilities.PolicyContentRejected)
		// A retained-only fold is not a publication: do not resolve
		// partial-outcome marks (the helper accepted nothing) and do not
		// touch publishedSnapshot/lastSnapshotHash/applied identity. The
		// generation bump makes the restart tick see unpublished work;
		// syncSnapshotLocked's publish re-samples any unresolved section.
		_ = resampled
		m.bumpRetainedGenerationLocked(&next)
		m.adoptPublishedGenerationLocked(&next, next.Generation)
		m.lastSnapshot = &next
		m.publishBindingIfindexViewIfActiveLocked()
		m.rebuildNeighborIndex()
		m.rebuildMonitoredIfindexes()
		return nil
	}

	if err := m.ensureRequiredSnapshotProtocolLocked(m.lastSnapshot); err != nil {
		if disarmErr := m.disarmSnapshotProtocolFailureLocked(err); disarmErr != nil {
			slog.Warn("userspace: failed to disarm helper after refusing snapshot publish",
				"protocol_err", err, "err", disarmErr)
		}
		slog.Warn("userspace: refusing snapshot publish to incompatible helper", "err", err)
		// #3780: the intended new inactive-bit view was NOT applied.
		// Report failure so the daemon retries on the next scheduler
		// tick and surfaces the stale-enforcement metric.
		return fmt.Errorf("userspace: refusing snapshot publish to incompatible helper: %w", err)
	}
	// #16153 (P3): retained clone + bump via the shared pipeline (this
	// publisher is a non-prehashed requestApplySnapshotLocked caller, so
	// its post-publish hash stays authoritative — see the pipeline doc).
	next, _ := m.cloneRetainedSnapshotLocked()
	nextGeneration := m.bumpRetainedGenerationLocked(&next)
	_ = nextGeneration
	next.Config = cfg
	next.schedulerActiveState = copyPolicySchedulerActiveState(activeCopy)
	next.schedulerActiveStateSet = true
	next.schedulerFailClosed = failClosed
	resampled := m.resampleUnresolvedSectionsLocked(&next) // #9684
	// #6480: rebuild the schedule-affected policy + address-book sections
	// (threading the cached feed overlay, #2049) and re-apply the StableZoneID
	// zone quarantine's policy scrub via the shared helper, so this scheduler-only
	// republish and the route-overlay republish stay in lockstep and neither ships
	// a policy referencing a quarantined zone absent from the inherited next.Zones.
	if err := m.rebuildScheduledPolicySectionsWithLatchLocked(&next, cfg, activeCopy, failClosed); err != nil {
		slog.Warn("userspace: skipping policy-scheduler republish; retaining prior snapshot", "err", err)
		// #3780: the prior snapshot is retained, which for a CLOSING window means
		// the old permit stays live. Report failure so the transition is retried
		// on the next scheduler tick until the rebuild succeeds and converges.
		return fmt.Errorf("userspace: %w", err)
	}
	m.refreshCaptureAuthorityLocked(&next)
	// #10500: the scheduler rebuild recomputes content-rejection reasons;
	// record before publish so the manager stamp follows this attempt.
	m.recordPolicyContentRejectionLocked(next.Capabilities.PolicyContentRejected)

	publishSnap := next
	publishSnap.Neighbors = filterPublishableNeighbors(next.Neighbors)
	var status ProcessStatus
	// #2124: disarm before publishing an unsupported-config snapshot (see
	// disarmBeforeUnsupportedPublishLocked). cfg is this snapshot's config.
	if err := m.disarmBeforeUnsupportedPublishLocked(&publishSnap); err != nil {
		slog.Warn("userspace: failed to disarm before unsupported-config policy scheduler publish", "err", err)
		// #3780: disarm failed and the new snapshot was not published —
		// report failure so the transition retries.
		return fmt.Errorf("userspace: disarm before unsupported-config policy scheduler publish: %w", err)
	}
	if err := m.requestApplySnapshotLocked(&publishSnap, &status); err != nil {
		slog.Warn("userspace: failed to publish policy scheduler state", "err", err)
		// #3780: THE fail-open path from the issue. apply_snapshot did
		// not land, so the helper keeps the OLD inactive bits — a permit
		// past its window stays live. Report failure so the daemon
		// retries autonomously on the next scheduler tick.
		return fmt.Errorf("userspace: publish policy scheduler snapshot: %w", err)
	}
	// #15043/#16153: retain the prepared struct (copyPreparedSectionsBack
	// inside adoptPreparedPublishLocked), then the shared adopt. The
	// helper accepted the snapshot, so its scheduler bits now match the
	// desired state; every return above leaves the applied cache unchanged.
	// #9520: adopt commits the generation apply_snapshot carried, which a
	// content-conflict republish moves past nextGeneration.
	m.adoptPreparedPublishLocked(&next, &publishSnap, "policy-scheduler", wasDebt, resampled)
	if err := m.applyHelperStatusLocked(&status); err != nil {
		// #3780: the snapshot DID land (generation bumped, lastSnapshot
		// updated above) — the schedule transition converged. A status
		// re-sync failure is observability only; do NOT force a retry
		// that would churn an identical snapshot.
		slog.Warn("userspace: failed to sync helper status after policy scheduler publish", "err", err)
	}
	return nil
}

// HeartbeatPolicyScheduler refreshes the current scheduled-policy lease without
// rebuilding a snapshot or changing its generation.
func (m *Manager) HeartbeatPolicyScheduler(ctx context.Context) {
	m.heartbeatPolicySchedulerAt(ctx, time.Now())
}

func (m *Manager) heartbeatPolicySchedulerAt(ctx context.Context, now time.Time) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if !m.hasScheduledPolicySnapshot || m.policySchedulerVersion == 0 {
		return
	}
	if !m.lastSchedulerHeartbeatAt.IsZero() &&
		now.Sub(m.lastSchedulerHeartbeatAt) < time.Minute {
		return
	}
	if err := m.requestLocked(ControlRequest{
		Type:           "scheduler_heartbeat",
		Version:        m.policySchedulerVersion,
		SuppressStatus: true,
	}, nil); err == nil {
		m.lastSchedulerHeartbeatAt = now
	}
}

func (m *Manager) syncInterfaceAttachments(result *dataplane.CompileResult, snapshot *ConfigSnapshot) error {
	if result == nil {
		return nil
	}
	result.DetachedWithErrors = nil
	allowed := make(map[int]bool)
	for _, ifindex := range buildUserspaceIngressIfindexes(snapshot) {
		allowed[int(ifindex)] = true
	}
	// #16637: the raw ingress set still names a netdev compileZones
	// refused (raw-L3 wgN, a disabled interface) — its base row is
	// adjudicated, so it never leaves this set. A shim the refresh
	// reconcile attached before this fix (or any other stale attach on
	// such a netdev) would therefore survive every Compile. Drop
	// non-VLAN-child ifindexes the shared admission predicate refuses;
	// VLAN children stay allowed because the attach loops deliberately
	// keep delegated children tracked (their parent carries the traffic).
	for ifindex := range allowed {
		owner := interfaceOwnerRowForIfindex(snapshot, uint32(ifindex))
		if owner != nil && owner.VLANID > 0 && owner.ParentIfindex > 0 {
			continue
		}
		row := owner
		if row == nil {
			row = interfaceRowForIfindex(snapshot, uint32(ifindex))
		}
		if !refreshStructuralAttachAdmission(uint32(ifindex), row, owner) {
			delete(allowed, ifindex)
		}
	}
	// The retained snapshot is now authoritative at both call sites. If an
	// older arm-(a) failure left debt for an interface this snapshot accepts,
	// clear it only here — after acceptance. AttachXDP runs before acceptance
	// and must not clear debt, or a later pre-publish failure could reopen a
	// fence pinhole for the previous-good snapshot (#5485, #10519).
	allowedIfindexes := make([]int, 0, len(allowed))
	for ifindex := range allowed {
		allowedIfindexes = append(allowedIfindexes, ifindex)
	}
	sort.Ints(allowedIfindexes)
	m.bpfShim.ReconcileDetachDebt(allowedIfindexes)

	var detachErrs []error
	failed := make(map[int]struct{})
	xdpLinks := m.bpfShim.XDPLinks()
	xdpIfindexes := make([]int, 0, len(xdpLinks))
	for ifindex := range xdpLinks {
		xdpIfindexes = append(xdpIfindexes, ifindex)
	}
	sort.Ints(xdpIfindexes)
	for _, ifindex := range xdpIfindexes {
		if allowed[ifindex] {
			continue
		}
		if err := m.bpfShim.DetachXDP(ifindex); err != nil {
			slog.Error("userspace: detach XDP from non-data interface failed",
				"ifindex", ifindex, "err", err)
			detachErrs = append(detachErrs,
				fmt.Errorf("detach XDP from obsolete ifindex %d: %w", ifindex, err))
			failed[ifindex] = struct{}{}
		} else {
			m.releaseNICJournalByIfindex(ifindex)
		}
	}
	tcLinks := m.bpfShim.TCLinks()
	tcIfindexes := make([]int, 0, len(tcLinks))
	for ifindex := range tcLinks {
		tcIfindexes = append(tcIfindexes, ifindex)
	}
	sort.Ints(tcIfindexes)
	for _, ifindex := range tcIfindexes {
		if allowed[ifindex] {
			continue
		}
		if err := m.bpfShim.DetachTC(ifindex); err != nil {
			slog.Error("userspace: detach TC from non-data interface failed",
				"ifindex", ifindex, "err", err)
			detachErrs = append(detachErrs,
				fmt.Errorf("detach TC from obsolete ifindex %d: %w", ifindex, err))
			failed[ifindex] = struct{}{}
		}
	}
	if len(failed) > 0 {
		result.DetachedWithErrors = make([]int, 0, len(failed))
		for ifindex := range failed {
			result.DetachedWithErrors = append(result.DetachedWithErrors, ifindex)
		}
		sort.Ints(result.DetachedWithErrors)
	}
	return errors.Join(detachErrs...)
}

func configHasScheduledPolicy(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			if pol != nil && pol.SchedulerName != "" {
				return true
			}
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		if pol != nil && pol.SchedulerName != "" {
			return true
		}
	}
	return false
}

// policyScopeIsMultiZone reports whether a policy's scoped-global zone context
// (#4626 M03) holds more than one zone on either side — the exact shape the
// SINGULAR MatchFromZone/MatchToZone snapshot fields cannot represent, because
// config.ScopeSingular stamps only the first element onto them.
//
// A one-element scope is bit-identical in both shapes (singular == the one
// zone), and an unscoped global has both sides empty, so neither can be
// narrowed by a reader that ignores the plural fields. Restricting the
// predicate to len > 1 keeps the #5488 disarm blast radius to exactly the
// misrepresentable population.
//
// A set that CONTAINS the "any" wildcard alongside concrete zones is included
// conservatively: whether the singular field happens to land on "any" depends
// on element order, so the shape — not a coincidence of ordering — decides.
func policyScopeIsMultiZone(pol *config.Policy) bool {
	if pol == nil {
		return false
	}
	return len(pol.Match.FromZones) > 1 || len(pol.Match.ToZones) > 1
}

// ConfigHasMultiZoneScopedPolicy is the exported form of
// configHasMultiZoneScopedPolicy, for the #6650 CROSS-CHASSIS gate in
// pkg/daemon.
//
// It is a thin wrapper rather than a copy on purpose. The local gate (#5488)
// and the cross-chassis gate must arm on the SAME shape: two predicates that
// drift would mean a config the local helper refuses is still pushed to the
// peer, or the reverse. TestCrossChassisGateSharesTheLocalArmingPredicate6650
// pins the sharing.
func ConfigHasMultiZoneScopedPolicy(cfg *config.Config) bool {
	return configHasMultiZoneScopedPolicy(cfg)
}

// configHasMultiZoneScopedPolicy scans every policy the snapshot builder lowers
// through buildOneRuleSnapshot — the global tier AND the zone-pair tier — for a
// multi-zone scope. Only global policies carry a zone scope today (the compiler
// never populates Match.FromZones/ToZones for a zone-pair policy), but the
// emitter stamps MatchFromZone/MatchToZone from the SAME Match fields for every
// rule, so the gate covers the whole emission surface rather than assuming the
// compiler's current tier discipline.
func configHasMultiZoneScopedPolicy(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		if policyScopeIsMultiZone(pol) {
			return true
		}
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			if policyScopeIsMultiZone(pol) {
				return true
			}
		}
	}
	return false
}

// ensureScopedGlobalZoneSetProtocolLocked is the #5488 fail-closed half of the
// v4 protocol bump. The bump itself makes a pre-v4 helper REFUSE the snapshot
// (both apply_snapshot and bump_fib_generation gate on exact version equality),
// which stops it from misreading the scope — but a refused snapshot leaves that
// helper ARMED on its previous-good image, still forwarding, with the newly
// committed deny never installed. This gate closes that window the way the
// project's other required-protocol gates do: the caller
// (ensureRequiredSnapshotProtocolLocked) disarms the helper and the commit
// aborts with an operator-visible reason, instead of reporting success against
// a dataplane running a policy set the helper cannot represent.
func (m *Manager) ensureScopedGlobalZoneSetProtocolLocked(cfg *config.Config) error {
	if !configHasMultiZoneScopedPolicy(cfg) {
		return nil
	}
	if m.lastStatus.ConfigSnapshotProtocolVersion >= MinProtocolMultiZoneScopedPolicy {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		if status.ConfigSnapshotProtocolVersion >= MinProtocolMultiZoneScopedPolicy {
			return nil
		}
	}
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for multi-zone scoped global policies "+
			"(an older helper reads only the singular match from-zone/to-zone and would NARROW the scope)",
		ErrScopedGlobalZoneSetProtocolIncompatible,
		m.lastStatus.ConfigSnapshotProtocolVersion,
		MinProtocolMultiZoneScopedPolicy,
	)
}

// ConfigHasMultiRoutingInstanceNAT64 reports whether cfg carries a
// NAT64 rule-set scoped to MORE THAN ONE routing-instance — the shape
// a pre-v64 reader truncates to the singular. Exported for the #16049
// cross-chassis gate in pkg/daemon; thin wrapper over the same
// predicate that arms the local gate (drift would desync the two).
func ConfigHasMultiRoutingInstanceNAT64(cfg *config.Config) bool {
	return configHasMultiRoutingInstanceNAT64(cfg)
}

func configHasMultiRoutingInstanceNAT64(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, rs := range cfg.Security.NAT.NAT64 {
		// #17139: count the effective (post-lowering, deduped) union —
		// the same set the snapshot builder ships — so a divergent
		// singular (r1) beside a non-empty plural ([r2]) arms this gate
		// for the [r2 r1] wire set, while default+""+flag collapsing to
		// one wire token does not.
		if len(config.NAT64EffectiveRoutingInstances(cfg, rs)) > 1 {
			return true
		}
	}
	return false
}

// ensureNAT64RoutingInstanceListProtocolLocked is the #16049
// fail-closed half of the v64 bump, sibling of the #5488 zone-set
// gate: a pre-v64 helper reads only the singular from_routing_instance
// and truncates a multi-RI scope, so the commit aborts (helper
// disarmed by the caller) instead of reporting success against a
// dataplane that never translates the dropped RIs' traffic.
func (m *Manager) ensureNAT64RoutingInstanceListProtocolLocked(cfg *config.Config) error {
	if !configHasMultiRoutingInstanceNAT64(cfg) {
		return nil
	}
	if m.lastStatus.ConfigSnapshotProtocolVersion >= MinProtocolNAT64RoutingInstanceList {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		if status.ConfigSnapshotProtocolVersion >= MinProtocolNAT64RoutingInstanceList {
			return nil
		}
	}
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for multi-routing-instance NAT64 scopes "+
			"(an older helper reads only the singular from-routing-instance and would TRUNCATE the scope)",
		ErrNAT64RoutingInstanceListProtocolIncompatible,
		m.lastStatus.ConfigSnapshotProtocolVersion,
		MinProtocolNAT64RoutingInstanceList,
	)
}

// ensureSecureTunnelProtocolLocked is the fail-closed half of the #5619/#6691
// protocol bumps — v5 (the SecureTunnel field), v6 (the every-owner refusal
// rule) and v7 (the fabric parent's verdict). It compares against
// MinProtocolSecureTunnelRefusal, which is the LAST of those three (7): each of
// the three changes what an older helper does with the same snapshot, so the
// first version that reads the WHOLE contract is 7, and a helper below it
// misreads at least one part.
//
// #6648 changed this from `ProtocolVersion` to that pinned floor. The old
// spelling was not "the same number written differently": it made every future
// bump for an UNRELATED wire feature retroactively re-arm this gate, and report
// the secure-tunnel reason for a helper that reads the refusal contract
// perfectly well. The pin must move only when a FOURTH change to the refusal
// contract lands — never to track the shared constant. (The 7 -> 8 bump was
// collision resolution against #6722's parallel v5, not a change to this
// contract; ProtocolVersion's own comment carries that history.)
// An older helper REFUSES the snapshot outright,
// which stops it from planning a binding for the xfrmi — but a refused snapshot
// leaves that helper ARMED on its previous-good image while the commit reports
// success. This gate closes that window the way the sibling gates do: the
// caller disarms the helper and the commit aborts with an operator-visible
// reason.
//
// Scoped by snapshotRequiresRefusalProtocol (ingress_exclusions.go), which asks
// the CONTRIBUTOR ENUMERATION whether this snapshot carries an unbindable
// verdict a pre-bump helper cannot reproduce. Three earlier scopes were narrower
// and each was wrong for the same reason — they named the evidence they knew
// about instead of asking who produces it:
//
//   - "no route-based IPsec" outlived the round-8 widening. With zero VPNs
//     configured the scope is false with no live xfrmi and TRUE with a stale
//     live `st10`, which is right: a stale xfrmi is exactly the case an operator
//     cannot fix by editing the config, so an under-version helper must not stay
//     armed for it.
//   - A hand-mirrored re-derivation (round 8) took a SECOND RTM_GETLINK dump, so
//     an xfrm device visible to the builder's dump and gone by this one left the
//     gate silent for a snapshot carrying SecureTunnel=true. Two samples of a
//     changing kernel are two answers; round 9 made it a property of the code by
//     reading the applied rows, of which there is ONE classification per
//     snapshot.
//   - Reading the rows ALONE (round 9) then went silent for round 10's fabric
//     verdict, which is carried by no row at all — the #6691 round 11 blocker,
//     and the reason the scope is now derived from the same enumeration the
//     verdict is rather than from a second list beside it.
//
// The honest statement of the scope: an operator whose snapshot contains no
// verdict the older helper would decide differently is never blocked by a
// version mismatch that cannot affect them.
//
// This does NOT eliminate every re-sample in the package —
// UserspaceBoundLinuxInterfaces still builds its own snapshot from a bare
// *config.Config, because that is the only thing its daemon call sites have.
// What it eliminates is the sample whose disagreement was UNSAFE: a silent gate
// leaves an under-version helper armed on its previous-good image. The
// allowlist's remaining sample is conservative in its own direction (see its
// degrade-to-nil path) and cannot leave a helper armed.
func (m *Manager) ensureSecureTunnelProtocolLocked(snap *ConfigSnapshot) error {
	if !snapshotRequiresRefusalProtocol(snap) {
		return nil
	}
	if m.lastStatus.ConfigSnapshotProtocolVersion >= MinProtocolSecureTunnelRefusal {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		if status.ConfigSnapshotProtocolVersion >= MinProtocolSecureTunnelRefusal {
			return nil
		}
	}
	// ARM ON AN OBSERVED VERSION, NEVER ON THE ABSENCE OF ONE (#6691 round 10).
	//
	// Reaching here without helperStatusObserved means no helper has ever
	// answered this Manager: lastStatus is a zero value and the live status
	// request just failed too. The version compared above was 0 because there
	// is no helper to have a version, not because a helper reported an old one
	// — so there is nothing to be incompatible WITH, and arming would disarm a
	// dataplane and abort the operator's commit on the strength of a reading
	// that never happened.
	//
	// It is reachable, not defensive. The deferred-worker arm
	// (manager_worker_arm_5134.go) calls this gate through
	// ensureRequiredSnapshotProtocolLocked BEFORE any helper liveness check, so
	// a pending-XSK re-arm attempted while the helper is down took the abort
	// path on a config that had merely acquired a live xfrm device.
	//
	// An observed 0 still arms: a helper that answers without the field IS too
	// old, and helperStatusObserved is what separates that from silence —
	// the value alone cannot (manager.go).
	//
	// SCOPE: this gate only. The three sibling required-protocol gates in this
	// file share the shape and the question of what each SHOULD do when the
	// helper has never reported is #7002, which has to weigh each one's own
	// fail-closed argument. Fixing the one this PR introduces is not a licence
	// to change three others under the same commit.
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for a device-level AF_XDP binding refusal "+
			"(a route-based IPsec secure tunnel, or a fabric parent netdev refused with no interface stanza to "+
			"carry the flags; an older helper cannot read the verdict and plans an AF_XDP binding for that "+
			"netdev, and an xfrm device's single RX queue then becomes the global minimum and collapses every "+
			"interface to one queue and one worker)",
		ErrSecureTunnelProtocolIncompatible,
		m.lastStatus.ConfigSnapshotProtocolVersion,
		MinProtocolSecureTunnelRefusal,
	)
}

func (m *Manager) ensurePMechProtocolLocked(snap *ConfigSnapshot) error {
	if snap == nil ||
		(len(snap.IpsecTunnelRows) == 0 &&
			(snap.PMechInventory == nil || len(snap.PMechInventory.TunnelRows) == 0)) {
		return nil
	}
	observed := m.lastStatus.ConfigSnapshotProtocolVersion
	if observed >= MinProtocolPMech {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		observed = status.ConfigSnapshotProtocolVersion
		if observed >= MinProtocolPMech {
			return nil
		}
	}
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for an active P-MECH route/policy inventory",
		ErrPMechProtocolIncompatible,
		observed,
		MinProtocolPMech,
	)
}

func (m *Manager) ensurePolicySchedulerProtocolLocked(cfg *config.Config) error {
	if !configHasScheduledPolicy(cfg) {
		return nil
	}
	if m.lastStatus.ConfigSnapshotProtocolVersion >= MinProtocolPolicyScheduler {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		if status.ConfigSnapshotProtocolVersion >= MinProtocolPolicyScheduler {
			return nil
		}
	}
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for policy scheduler snapshots",
		ErrPolicySchedulerProtocolIncompatible,
		m.lastStatus.ConfigSnapshotProtocolVersion,
		MinProtocolPolicyScheduler,
	)
}

func (m *Manager) ensurePersistentSourceNATProtocolLocked(cfg *config.Config) error {
	if !userspaceConfigUsesPersistentSourceNAT(cfg) {
		return nil
	}
	if m.lastStatus.ConfigSnapshotProtocolVersion >= MinProtocolPersistentSourceNAT {
		return nil
	}
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		if status.ConfigSnapshotProtocolVersion >= MinProtocolPersistentSourceNAT {
			return nil
		}
	}
	if m.noHelperVersionObservedLocked() {
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d < required %d for persistent source NAT snapshots",
		ErrPersistentSourceNATProtocolIncompatible,
		m.lastStatus.ConfigSnapshotProtocolVersion,
		MinProtocolPersistentSourceNAT,
	)
}

// noHelperVersionObservedLocked reports that NO helper has ever told this
// Manager a config-snapshot protocol version — the state every required-protocol
// gate must DEFER on rather than arm (#7002).
//
// WHY DEFER. Arming here aborts the operator's commit and DISARMS a dataplane
// that is not running, on the strength of a reading that never happened — a
// brick, not a fence (#1960). The fail-closed property is kept one step later:
// when the helper returns it gets a fresh apply, and if it is genuinely too old
// its own exact-equality gate refuses that snapshot. This is the answer #6691
// round 10 and #6722 each reached independently; #7002 exists because the other
// three gates had not been brought in line.
//
// WHY BOTH TERMS. Three states share one value. "Never observed" and "a helper
// ANSWERED reporting 0" both leave ConfigSnapshotProtocolVersion at 0, and only
// the first is not evidence of a mismatch — a helper that answers with 0 is one
// old enough not to emit the field, exactly what these gates exist to refuse.
// helperStatusObserved is what separates them, which is why manager_status.go
// maintains the two as a PAIR in one function.
//
// In production the pair is always consistent — lastStatus is written only by
// setLastStatusLocked (which sets the flag) and clearLastStatusLocked (which
// clears both) — so on every reachable state this conjunction is EXACTLY
// `!helperStatusObserved`. The version term is what makes the predicate
// well-defined on the inconsistent pair too, and it resolves that pair toward
// ARMING: a non-zero version with no recorded observation is treated as an
// observation. That is the fail-closed direction, and it is the direction a
// future producer that forgets the flag should land in.
func (m *Manager) noHelperVersionObservedLocked() bool {
	return !m.helperStatusObserved && m.lastStatus.ConfigSnapshotProtocolVersion <= 0
}

// ensureRequiredSnapshotProtocolLocked takes the SNAPSHOT, not the config
// (#6691 round 9).
// Three of the six gates are pure config questions and read snap.Config
// exactly as before. The secure-tunnel and P-MECH gates are not: they read
// kernel- or inventory-derived authority stamped onto the snapshot by its
// builder. The secure-tunnel flag is sampled from the KERNEL, and asking the
// same question from a config a moment later is asking a different kernel.
// With an xfrm device visible to the snapshot builder's dump and gone by the
// gate's, the built snapshot carried SecureTunnel=true on `st10` while the
// gate returned false, so an under-version helper stayed ARMED on its
// previous-good image for exactly the snapshot the gate exists to refuse.
//
// Passing the snapshot makes each snapshot-derived gate use the exact authority
// by construction rather than by two samples agreeing. Every call site already
// had one in scope: the apply paths pass the snapshot they are about to
// publish, and the poll/status/HA paths pass m.lastSnapshot, which is the
// snapshot actually being enforced — a strictly better oracle than re-deriving
// from config on a poll tick.
func (m *Manager) ensureRequiredSnapshotProtocolLocked(snap *ConfigSnapshot) error {
	var cfg *config.Config
	if snap != nil {
		cfg = snap.Config
	}
	if err := m.ensurePolicySchedulerProtocolLocked(cfg); err != nil {
		return err
	}
	if err := m.ensurePersistentSourceNATProtocolLocked(cfg); err != nil {
		return err
	}
	if err := m.ensureScopedGlobalZoneSetProtocolLocked(cfg); err != nil {
		return err
	}
	if err := m.ensureNAT64RoutingInstanceListProtocolLocked(cfg); err != nil {
		return err
	}
	if err := m.ensurePMechProtocolLocked(snap); err != nil {
		return err
	}
	// Between the existing pair, secure-tunnel runs before egress-zone. Since
	// #6648 they no longer fence the same number — the secure-tunnel gate asks
	// "can this helper read the refusal contract?" (floor 7) and the egress-zone
	// gate asks "will this helper accept our snapshot at all?" (exact equality
	// with ProtocolVersion) — so both fire only for a helper below BOTH, and the
	// order still decides which sentinel the caller sees there. The secure-tunnel
	// gate is SCOPED (snapshotRequiresRefusalProtocol — it returns nil unless the
	// snapshot actually carries a flagged row) while the egress-zone gate is
	// UNCONDITIONAL, so asking the specific one first reports the narrower, more
	// actionable reason when it applies and falls through to the general one
	// otherwise. Fail-closed either way: both sentinels are in
	// requiredProtocolGateSentinels, so the commit aborts and the helper is
	// disarmed regardless of which one is returned.
	if err := m.ensureSecureTunnelProtocolLocked(snap); err != nil {
		return err
	}
	return m.ensureEgressZoneProtocolLocked()
}

// ensureEgressZoneProtocolLocked refuses to commit against a running helper
// that does not speak this binary's snapshot contract (#6722).
//
// Takes no config: every snapshot carries EgressZone, so unlike the sibling
// gates there is no shape to test. What it IS conditional on is having actually
// OBSERVED a helper version. That conditioning is load-bearing for #1960
// no-brick: `lastStatus` is zero before the first handshake, and a gate that
// fired on "version unknown" would abort every commit made while the helper is
// down or still starting — a brick, not a fence. When no version can be learned
// this returns nil and the pre-existing behaviour stands (the helper's own
// exact-equality gate refuses the snapshot and the apply surfaces that error).
//
// The comparison is EQUALITY. `>=` would pass a helper NEWER than this binary,
// whose own gate would then refuse our snapshot anyway, and — the reason the
// shape matters — a `> N` spelling stays green at exactly the version that
// collides.
func (m *Manager) ensureEgressZoneProtocolLocked() error {
	observed := m.lastStatus.ConfigSnapshotProtocolVersion
	if observed == ProtocolVersion {
		return nil
	}
	// Re-ask before failing: `lastStatus` may predate a helper restart onto a
	// matching build, and the sibling gates take the same second look.
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err == nil {
		m.recordHelperStatusLocked(&status)
		observed = status.ConfigSnapshotProtocolVersion
		if observed == ProtocolVersion {
			return nil
		}
	}
	// #7002, deliberately NOT unified onto noHelperVersionObservedLocked.
	//
	// This gate is the one that keeps `observed <= 0`, and the reason is
	// measured rather than stylistic. The shared predicate resolves "a helper
	// ANSWERED reporting 0" toward ARMING, which is the stronger reading and the
	// one ensureSecureTunnelProtocolLocked argues for. But no shipping helper
	// reports 0 — lifecycle.rs sets the field unconditionally to a non-zero
	// constant — so the case this gate would newly fence does not occur, while
	// the cost is real and wide: unlike its four siblings this gate has NO shape
	// predicate, so it runs on every commit and every route-overlay publish, and
	// tightening it fences any caller whose status probe answers with a partial
	// or stub ProcessStatus (measured: TestSyncFabricStatePersistsResolvedFabrics
	// IntoLastSnapshot reds on exactly that).
	//
	// Changing a deliberate, documented #6722 design for a benefit that cannot
	// currently be reached is a revert wearing the shape of a fix. The
	// divergence is recorded in the #7002 census test instead, so a later change
	// that makes a zero-reporting helper reachable finds the note.
	if observed <= 0 {
		// No helper has told us a version. Not evidence of a mismatch.
		return nil
	}
	return fmt.Errorf(
		"%w: helper config snapshot protocol version %d != required %d. The "+
			"interface rows changed shape in #6722: the egress security zone is "+
			"now decided by the control plane and carried in `egress_zone`, and "+
			"the `reth_projection` field the older contract carried is gone. A "+
			"helper on the other side of that change resolves NO egress zone for "+
			"an interface described by several rows — measured, both RETH "+
			"ifindexes of the reference cluster — so every transit flow out of "+
			"them falls to the default policy. Restart the userspace dataplane "+
			"helper onto the build that ships with this xpfd (they are pushed "+
			"together by `make cluster-deploy` / `make test-deploy`), then commit "+
			"again",
		ErrEgressZoneProtocolIncompatible,
		observed,
		ProtocolVersion,
	)
}

// disarmSnapshotProtocolFailClosedLocked is the shared fail-closed action for a
// required-protocol gate hit on a publish path (#5488 F7). It disarms the helper
// — the fail-closed contract of requiredProtocolGateSentinels — and, when the
// disarm ITSELF fails, additionally drives the userspace_ctrl shim to Enabled=0
// on the paths whose classifier BPF maps were already mutated IN PLACE.
//
// Why the extra step. A failed disarm leaves the helper ARMED on its
// previous-good Rust snapshot. On a same-plan refresh the ingress/local/
// interface-NAT classifier maps were already rewritten to the NEW plan with
// ctrl still enabled (syncUserspaceClassifierMapsFailClosedLocked), so simply
// returning would leave the XDP shim redirecting transit to XSK against maps a
// generation AHEAD of the snapshot the helper is enforcing. That is precisely
// the "fail-OPEN security/availability mismatch" failClosedUserspaceCtrlMapLocked
// exists to prevent (#4959), and the reason publishPreparedSnapshotFailClosedLocked
// takes the same mapsMutatedInPlace flag. Driving ctrl to 0 drops transit to the
// kernel-only fail-closed posture until a later good commit re-publishes.
//
// mapsMutatedInPlace MUST mirror the flag the caller passes to
// publishPreparedSnapshotFailClosedLocked, which is the codebase's oracle for "the
// classifier maps are ahead of the applied snapshot": samePlanRefresh in Compile,
// unconditionally true in syncSnapshotLocked (its only producer of an
// unpublished lastSnapshot is Compile's pendingXSKStartup branch, which always
// mutates the maps in place). The bootstrap path already programmed
// ctrl.Enabled=0, so it needs no extra fail-closed.
//
// Every failClosedUserspaceCtrlMapLocked return path PRESERVES cause (returned
// as-is, or wrapped with errors.Join), so the gate sentinel still satisfies
// IsRequiredProtocolGateError and the commit still ABORTS. A fail-closed disarm
// must never be downgraded into a promoted commit (#2138).
func (m *Manager) disarmSnapshotProtocolFailClosedLocked(snapshot *ConfigSnapshot, protocolErr error, mapsMutatedInPlace bool) error {
	disarmErr := m.disarmSnapshotProtocolFailureLocked(protocolErr)
	if disarmErr == nil {
		return protocolErr
	}
	joined := errors.Join(protocolErr, disarmErr)
	if !mapsMutatedInPlace {
		return joined
	}
	return m.failClosedUserspaceCtrlMapLocked(snapshot, joined)
}

func (m *Manager) disarmSnapshotProtocolFailureLocked(protocolErr error) error {
	if m.proc == nil || m.proc.Process == nil {
		return nil
	}
	req := ControlRequest{
		Type: "set_forwarding_state",
		Forwarding: &ForwardingControlRequest{
			Armed: false,
		},
	}
	var status ProcessStatus
	if err := m.requestLocked(req, &status); err != nil {
		return fmt.Errorf("userspace: disarm helper after snapshot protocol error: %w", err)
	}
	// #9770: the disarm landed; reclaim pre-enable orphans under the session fence.
	// No-op post-enable by design (failback recovery needs those rows). This emitter
	// has no already-disarmed short-circuit, so a repeat disarm re-runs the fence
	// harmlessly (nothing new orphaned while disarmed) at publish frequency.
	m.drainAndClearSteeringRowsLocked("protocol-failure-disarm")
	if err := m.applyHelperStatusLocked(&status); err != nil {
		m.recordHelperStatusLocked(&status)
		return fmt.Errorf("userspace: sync helper status after snapshot protocol fail-closed disarm: %w", err)
	}
	slog.Warn("userspace: disarmed helper after snapshot protocol error", "err", protocolErr)
	return nil
}
