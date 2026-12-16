package userspace

import (
	"encoding/hex"
	"errors"

	"log/slog"
	"strings"
	"time"
)

// #9520: apply_snapshot content identity.
//
// A generation used to be the whole identity of an applied snapshot. The helper
// admitted a same-generation apply without looking at its content, flow-cache
// entries are stamped with (generation, fib), and session policy stamps and the
// #8356 re-derivation with the generation alone. Three republish paths
// (UpdatePolicyScheduleState, PublishRouteOverlaySnapshot,
// retryDeferredWorkerArmLocked) send m.generation+1 and commit it only after a
// nil return, while the helper commits an apply before it writes a response
// byte. So a deadline error after a landed apply leaves m.generation behind the
// helper, and the retry REBUILDS its content (routes, scheduler bits) and
// re-sends the landed generation with different content. Compile never reuses a
// generation, but it can collide with that landed one, because the republish
// never advanced m.generation.
//
// The fix has two halves, and neither is enough alone:
//   - every apply_snapshot carries ContentDigest, and the helper refuses a reused
//     generation whose digest differs from the installed snapshot's, before any
//     mutation (userspace-dp/src/server/handlers/snapshot.rs);
//   - that refusal, and only that refusal, proves the helper HOLDS the
//     generation, so requestApplySnapshotPreparedLocked consumes it and republishes once
//     on the next one. Without this half the refusal is a non-converging loop:
//     every retry re-sends the same generation and is refused again.

// snapshotContentConflictPrefix is the helper's SNAPSHOT_CONTENT_CONFLICT_PREFIX
// (userspace-dp/src/protocol/control.rs).
// TestSnapshotContentConflictPrefixMatchesTheHelper9520 reads the Rust constant,
// so the two spellings cannot drift apart silently.
const snapshotContentConflictPrefix = "snapshot content conflict at reused generation:"

// isSnapshotContentConflict reports whether err is the helper's in-band refusal
// of an apply that reused its installed generation with different content. Only
// an in-band refusal qualifies: a transport error proves nothing about what the
// helper holds (errHelperRejected).
func isSnapshotContentConflict(err error) bool {
	var rejected *helperRejectedError
	return errors.As(err, &rejected) && strings.HasPrefix(rejected.msg, snapshotContentConflictPrefix)
}

// errRGProviderNotWired marks a snapshot send refused because the RG
// ownership provider is not wired (#15919). Like errSnapshotDigest it
// provably never reached the helper, so it must never adopt retry-debt
// authority; callers surface it and the next wired publish converges.
var errRGProviderNotWired = errors.New("userspace: RG primary provider not wired; refusing snapshot publish until cluster ownership is available (#15919)")

// errSnapshotDigest marks a snapshot whose content digest cannot be computed.
// The request body marshals the same content, so a snapshot that fails here
// provably never reached the helper: retry is futile and the failure must
// never adopt retry-debt authority (#9642, isKnownUnsentFailure).
var errSnapshotDigest = errors.New("userspace: cannot compute the apply_snapshot content digest")

// stampSnapshotContentDigest sets snap.ContentDigest from snapshotContentHash. It
// refuses rather than sending an empty digest: the request body is the JSON
// encoding of the same struct, so a hash that cannot marshal means the request
// cannot either.
func stampSnapshotContentDigest(snap *ConfigSnapshot) error {
	sum, ok := snapshotContentHash(snap)
	if !ok {
		return errSnapshotDigest
	}
	snap.ContentDigest = hex.EncodeToString(sum[:])
	return nil
}

// stampSnapshotContentDigestPrehashed stamps snap.ContentDigest from a
// hash the publisher already computed over this exact snapshot (#15955).
// The caller must have computed sum via snapshotContentHash (or
// snapshotContentHashWithClear) over the final form being sent — after
// the publishable-neighbor filter and any apply-time preparation — and
// must pass the ClearPolicies value in force at that computation: the
// digest is stamped before the send spends the marker, so a pre-send
// hash that described the unspent marker cannot be reproduced from the
// post-send struct. A nil/failed pre-hash falls back to recomputing.
func stampSnapshotContentDigestPrehashed(snap *ConfigSnapshot, sum [32]byte, ok bool) error {
	if !ok {
		return stampSnapshotContentDigest(snap)
	}
	snap.ContentDigest = hex.EncodeToString(sum[:])
	return nil
}

// requestApplySnapshotPrehashedLocked is requestApplySnapshotPreparedLocked
// with the content-digest hash supplied by the caller (#15955). Publishers
// that already hashed the final snapshot for their dedup compare pass that
// hash here so the send site does not marshal+SHA-256 the same struct a
// second (and third) time under m.mu. Publishers that cannot prove the
// hash describes the exact struct being sent — notably every
// requestApplySnapshotLocked caller, whose prepareSnapshotForApply step
// can rebuild sections after any earlier hash — must keep calling
// requestApplySnapshotPreparedLocked and pay the stamp hash.
func (m *Manager) requestApplySnapshotPrehashedLocked(snap *ConfigSnapshot, status *ProcessStatus, sum [32]byte, sumOK bool) (err error) {
	return m.requestApplySnapshotInternalLocked(snap, status, sum, sumOK, true)
}

// prepareSnapshotForApply detaches and revalidates interface rows before
// classification and send, then rebuilds the snapshot sections derived
// from those rows so no derived ifindex can outlive the row it came from
// (#14209).
func (m *Manager) prepareSnapshotForApply(snap *ConfigSnapshot) {
	// #11086: re-resolve interface rows against the live kernel before
	// classification, digest, and send. revalidateSnapshotIfindexes detaches
	// the interface backing array and LinkUp pointers before mutating them.
	if m != nil {
		m.revalidateChangedIfindex = false
	}
	refreshed, dropped := revalidateSnapshotIfindexes(snap)
	if refreshed+dropped > 0 {
		if m != nil {
			m.revalidateChangedIfindex = true
		}
		slog.Info("userspace: snapshot interface rows revalidated at apply",
			"refreshed", refreshed, "dropped", dropped)
		m.rebuildDerivedSectionsAfterRevalidate(snap)
		// #16056: revalidation may have dropped rows the summary still
		// counts (and rebuildDerivedSectionsAfterRevalidate returns
		// early on a config-less snapshot, whose rows it keeps as
		// revalidated). The helper refuses a summary/section mismatch,
		// so the count follows the rows actually published.
		snap.Summary.InterfaceCount = len(snap.Interfaces)
		clearNonEmptySectionMarkers(snap)
	}
}

// rebuildDerivedSectionsAfterRevalidate re-derives the sections the full
// build computes FROM the interface rows — the interface rows themselves
// (#14333), Routes (connected rows and next-hop qualification read row
// ifindexes/addresses), Fabrics, TunnelEndpoints and
// MirrorConfigs/MirrorExclusions — against the revalidated rows (#14209).
//
// Before this rebuild, revalidation refreshed only Interfaces: a link
// recreated between build and apply shipped a current ingress row joined
// to tunnel/mirror egress rows carrying the OLD ifindex (Rust consumes
// the tunnel endpoint's own ifindex in forwarding_build/tunnels.rs), and
// a vanished link kept its connected route and mirror. It also shipped
// the build-time link metadata: revalidation discarded the live MTU, MAC
// and addresses, and a row built while its link was absent (Ifindex 0)
// was never stamped with an EgressZone, because stampEgressZones skips
// Ifindex<=0 rows (#14333). The link-event refresh
// (RefreshInterfaceRowsForLink) already rebuilds exactly these sections
// after revalidating; the normal apply now does the same, from the same
// builders, so the two paths cannot drift.
// The rebuild runs ONLY when revalidation actually moved a row, and only
// when the snapshot carries its Config: without a config there is nothing
// to derive from, and a hand-built snapshot's derived rows are its
// author's own. When it runs, the freshly rebuilt rows are re-quarantined
// (quarantineCollidingZones unzones tunnel endpoints of quarantined
// zones) and ZoneSetValidated is recomputed exactly as
// RefreshInterfaceRowsForLink does, so a rebuild can never resurrect a
// quarantined zone's tunnel or stale validation state. A route build
// error keeps the previously derived rows: they were built from the same
// config, and failing the apply over a transient kernel enumeration
// error would discard a snapshot whose interface rows are already
// correct — the stale-derived window stays bounded by the next apply.
//
// Fabrics use buildFabricSnapshotsFrom against the fresh xfrm sample
// taken above, NOT the plan-preserving resample: the binding plan key is
// computed AFTER prepareSnapshotForApply at every caller, so a fabric
// parent ifindex that moved with a recreated link moves the plan key
// with it and both planes replan together.
func (m *Manager) rebuildDerivedSectionsAfterRevalidate(snap *ConfigSnapshot) {
	if snap == nil || snap.Config == nil {
		return
	}
	cfg := snap.Config
	liveXfrm, xfrmDumpFailed := sampleLiveXfrmNetdevs()
	snap.xfrmDumpFailed = xfrmDumpFailed
	// #14333: rebuild the interface rows themselves, exactly as
	// RefreshInterfaceRowsForLink does. Revalidation refreshed only
	// Ifindex/ParentIfindex/LinkUp and discarded the live MTU, MAC and
	// addresses from buildLinkSnapshot, and stampEgressZones skips
	// Ifindex<=0 rows at build time — so a link that materialized
	// (0 -> N) in the build->apply window shipped with EgressZone "",
	// empty HardwareAddr, stale/empty Addresses and build-time RXQueues.
	// A full rebuild restamps every link-derived field from the same
	// builders the full build uses, so the two paths cannot drift.
	// The rebuilt rows are freshly built and not shared, so they are
	// revalidated in place once (no second detach) before deriving.
	// Only a config that actually describes interface rows may replace
	// them: a hand-built snapshot carrying rows its empty/foreign Config
	// does not describe keeps its author's rows (revalidated above).
	if snapshotHasInterfaceRows(cfg) {
		snap.Interfaces = buildInterfaceSnapshotsFrom(cfg, liveXfrm)
		snap.wgFanUpBaseRows = wgFanUpBaseRows(cfg)
		if refreshed, dropped := revalidateSnapshotIfindexesInPlace(snap); refreshed+dropped > 0 {
			if m != nil {
				m.revalidateChangedIfindex = true
			}
			slog.Info("userspace: rebuilt snapshot interface rows revalidated at apply",
				"refreshed", refreshed, "dropped", dropped)
		}
	}
	rgPrimary := m.rgPrimaryNowLocked()
	rebuildOverlay := m.routeOverlayForSnapshot(snap)
	if routes, capped, err := buildRouteSnapshotsWithRGPrimary(cfg, snap.Interfaces, rebuildOverlay, rgPrimary); err != nil {
		slog.Warn("userspace: keeping prior routes after apply-time rebuild failure (#14209)",
			"err", err)
	} else {
		snap.Routes = routes
		snap.builtRouteOverlay = cloneRouteOverlay(rebuildOverlay)
		snap.Interfaces = markConnectedRGPeerOwned(cfg, snap.Interfaces, rgPrimary)
		snap.LearnedRouteImportCapped = capped
	}
	snap.Fabrics = buildFabricSnapshotsFrom(cfg, liveXfrm)
	snap.BridgeDomains = buildBridgeDomainSnapshots(cfg, snap.Interfaces)
	snap.TunnelEndpoints = buildTunnelEndpointSnapshots(cfg, snap.Interfaces)
	snap.MirrorConfigs, snap.MirrorExclusions = buildMirrorConfigSnapshots(cfg, snap.Interfaces)
	// #14964: preserve both full-build quarantines on this snapshot rebuild.
	// Detach NAT rows before the reporter mutates only this publish copy.
	snap.SourceNAT = append([]SourceNATRuleSnapshot(nil), snap.SourceNAT...)
	snap.NAT64 = append([]NAT64RuleSnapshot(nil), snap.NAT64...)
	publishedZonesBefore := append([]ZoneSnapshot(nil), snap.Zones...)
	priorCollisions := snap.zoneIDCollisions
	priorValidated := snap.ZoneSetValidated
	collisions := quarantineCollidingZones(snap)
	if len(collisions) > 0 {
		snap.zoneIDCollisions = collisions
	}
	// #16056: the helper refuses a summary/section mismatch, so every
	// section this rebuild may have resized (Interfaces above, Zones and
	// Policies via quarantine) re-derives its summary count here,
	// unconditionally — the pre-quarantine retained count cannot ride
	// through a quarantine that shrank the published section.
	snap.Summary.InterfaceCount = len(snap.Interfaces)
	snap.Summary.ZoneCount = len(snap.Zones)
	snap.Summary.PolicyCount = len(snap.Policies)
	sameZones := len(snap.Zones) == len(publishedZonesBefore)
	if sameZones {
		for i := range snap.Zones {
			if snap.Zones[i].Name != publishedZonesBefore[i].Name || snap.Zones[i].ID != publishedZonesBefore[i].ID {
				sameZones = false
				break
			}
		}
	}
	if sameZones && len(priorCollisions) > 0 {
		snap.zoneIDCollisions = priorCollisions
	}
	if sameZones {
		snap.ZoneSetValidated = priorValidated && len(snap.Zones) > 0
	} else {
		snap.ZoneSetValidated = len(snap.Zones) > 0 && len(snap.zoneIDCollisions) == 0
	}
	reportInterfaceSNATPoolOverlaps(snap)
}

// requestApplySnapshotLocked prepares interface rows before sending the snapshot.
func (m *Manager) requestApplySnapshotLocked(snap *ConfigSnapshot, status *ProcessStatus) error {
	m.prepareSnapshotForApply(snap)
	m.consumeRevalidateAttachLocked(snap)
	return m.requestApplySnapshotPreparedLocked(snap, status)
}

// consumeRevalidateAttachLocked runs the pre-publish XDP attach reconcile
// when the most recent prepareSnapshotForApply revalidation moved a row to
// a recreated/materialized ifindex, and clears the flag (#15042). Every
// publisher that sends through requestApplySnapshotLocked or
// requestApplySnapshotPreparedLocked must consume it: before this, only
// applyCompiledSnapshot did, so a non-Compile republish (route-overlay,
// policy-scheduler, capture-authority, deferred worker-arm, deferred sync)
// adopted the new ifindex into lastSnapshot+hash without attaching, and
// the later link refresh then deduped on that hash before its own attach
// reconcile — leaving the interface unshimmed (fail-closed transit loss)
// until the next full Compile. Attach failure is fail-closed and does not
// fail the publish (see reconcileInterfaceAttachmentsForRefreshLocked).
// Caller holds m.mu.
func (m *Manager) consumeRevalidateAttachLocked(snap *ConfigSnapshot) {
	if m == nil || !m.revalidateChangedIfindex {
		return
	}
	m.reconcileInterfaceAttachmentsForRefreshLocked(snap)
	m.revalidateChangedIfindex = false
}

// requestApplySnapshotPreparedLocked is the ONLY site that sends apply_snapshot
// (TestApplySnapshotHasOneSendSite9520). Its caller has already detached and
// revalidated Interfaces when plan-key classification needs that sample;
// requestApplySnapshotLocked performs that preparation for other publishers.
// This function stamps the content digest over the exact struct being sent. On
// a content-conflict refusal it consumes the refused generation and republishes
// ONCE on the next one, updating snap.Generation in place. A caller commits its
// bookkeeping from snap.Generation after a nil return
// (adoptPublishedGenerationLocked). Every outcome is recorded by
// recordApplySnapshotOutcomeLocked.
//
// Any other error is returned unchanged and m.generation is left alone. #5134's
// rule that a failed apply must not burn a generation still holds for every
// failure except the one proving the helper has that generation. Only this
// refusal adds a second control round trip under m.mu, and each round trip is
// still bounded by requestDetailedLocked's #8526 deadline. Outside shutdown the
// worst-case m.mu hold on this refusal is therefore two round trips; once
// BeginControlShutdown has latched, the retry is skipped.
func (m *Manager) requestApplySnapshotPreparedLocked(snap *ConfigSnapshot, status *ProcessStatus) (err error) {
	return m.requestApplySnapshotInternalLocked(snap, status, [32]byte{}, false, false)
}

// requestApplySnapshotInternalLocked is the shared body of
// requestApplySnapshotPreparedLocked and requestApplySnapshotPrehashedLocked.
// The Locked suffix is load-bearing: the #8526 control-call census
// classifies control callers by that suffix (callers that do not take
// m.mu themselves must carry it), so renaming this helper without the
// suffix would silently remove the sole apply_snapshot send from the
// census. When prehashed is true, prehash/prehashOK carry a hash the
// caller proved describes snap exactly as sent, and the digest stamp
// reuses it instead of recomputing (#15955); otherwise the stamp
// computes the hash itself.
func (m *Manager) requestApplySnapshotInternalLocked(snap *ConfigSnapshot, status *ProcessStatus, prehash [32]byte, prehashOK bool, prehashed bool) (err error) {
	// #15919: this is the ONLY apply_snapshot send site, so gating here
	// covers every publisher (full Compile, route-overlay, link-refresh,
	// scheduler, capture-authority, worker-arm) with one check. A
	// clustered snapshot carries RG>0 connected rows whose peer-owned
	// marking is only meaningful once the daemon wired the cluster
	// ownership provider; before that the predicate fails open and an
	// unwired publish would install a peer-owned prefix as local transit
	// on the non-owner. Refuse the send (nothing reaches the helper, so
	// no generation is consumed and no retry debt is adopted); the
	// caller retains its prior snapshot and the next wired publish
	// converges. Manager.Compile refuses earlier with the same error;
	// this choke is the backstop for partial publishers that clone the
	// retained snapshot and bypass Compile. A snapshot with no Config
	// cannot be classified clustered, so it is not gated here (Compile's
	// cfg-based gate covers the full-build path).
	if snap != nil && snap.Config != nil && !m.rgProviderWiredForLocked(snap.Config) {
		return errRGProviderNotWired
	}
	// HARDENING (#15742 follow-up): refuse a snapshot whose published
	// policies disagree with EITHER its self-declared Summary.PolicyCount
	// OR the manager's stamped expectation from the last full Compile —
	// the 670274c712 defect class, caught here for EVERY builder path
	// (partial-republish clones and hand-built publishers bypass the
	// builder invariant), including the both-fields-zeroed shape. Same
	// refusal class as errRGProviderNotWired above: nothing reaches the
	// helper, so no generation is burned and no retry debt is adopted
	// (isKnownUnsentFailure matches errSnapshotPolicyMismatch).
	if sendErr := m.validateSnapshotForSend(snap); sendErr != nil {
		return sendErr
	}
	var stampErr error
	if prehashed {
		stampErr = stampSnapshotContentDigestPrehashed(snap, prehash, prehashOK)
	} else {
		stampErr = stampSnapshotContentDigest(snap)
	}
	if stampErr != nil {
		// Nothing was sent, so the helper's state is known to be unchanged.
		return stampErr
	}
	defer func() { m.recordApplySnapshotOutcomeLocked(err) }()
	// #15093: if this snapshot re-introduces scheduled policy after a
	// no-schedule era, send the heartbeat BEFORE the apply so the helper
	// never publishes the new snapshot against a stale lease. Best-effort:
	// an old helper rejects the verb and the snapshot still applies; the
	// post-apply seed below then runs as before.
	preHeartbeat := m.snapshotReintroducesScheduledLocked(snap)
	if preHeartbeat {
		m.sendSchedulerHeartbeatLocked()
	}
	// #15937/#19349: authorized-clear markers (ClearPolicies, ClearZones,
	// ClearInterfaces) are single-use. They ride this send (whichever
	// round trip ultimately lands the content) and are spent on the way
	// out — success, refusal, or lost response alike — so the retained
	// snapshot and its future partial clones can never replay any clear
	// authorization. A re-mark happens only when publish provenance is
	// re-established (full Compile, or syncSnapshotLocked retrying a
	// retained full build in debt).
	spendClearPolicies := snap.ClearPolicies
	spendClearZones := snap.ClearZones
	spendClearInterfaces := snap.ClearInterfaces
	defer func() {
		if spendClearPolicies {
			snap.ClearPolicies = false
		}
		if spendClearZones {
			snap.ClearZones = false
		}
		if spendClearInterfaces {
			snap.ClearInterfaces = false
		}
	}()
	err = m.requestLocked(ControlRequest{Type: "apply_snapshot", Snapshot: snap}, status)
	if err == nil {
		m.recordSchedulerSnapshotAppliedLocked(snap)
		// #15937 round-5: SINGLE CHOKE for stamp accounting. Every
		// publisher funnels through here and this is where acceptance
		// is KNOWN (nil round trip), so a full-build snapshot that
		// lands through ANY first-acceptance path (Compile, overlay,
		// scheduler, link-refresh, capture, worker-arm, deferred
		// sync — including a latch-preserving partial carrying the
		// retained full build) commits the stamp HERE. No publisher
		// can clear retry debt / the pending latch without passing
		// this point. Partials (fullBuild=false) never move it.
		if snap.fullBuild {
			m.commitExpectedPolicyCountFromLandedSnapshot(snap)
			m.commitHostDivergenceIfCurrentLocked(snap)
		}
		return nil
	}
	if !isSnapshotContentConflict(err) {
		return err
	}
	held := snap.Generation
	if m.generation < held {
		m.generation = held
	}
	if m.controlShutdownLatched() {
		// The process is stopping (#8526): a second round trip would only spend
		// the shutdown budget. The refused generation stays consumed, so nothing
		// re-sends it.
		return err
	}
	snap.Generation = m.generation + 1
	slog.Warn("userspace: helper holds this snapshot generation with different content "+
		"(an earlier publish landed without a response); republishing on the next generation",
		"held_generation", held, "generation", snap.Generation, "err", err)
	err = m.requestLocked(ControlRequest{Type: "apply_snapshot", Snapshot: snap}, status)
	if err == nil {
		m.recordSchedulerSnapshotAppliedLocked(snap)
		if snap.fullBuild {
			m.commitExpectedPolicyCountFromLandedSnapshot(snap)
			m.commitHostDivergenceIfCurrentLocked(snap)
		}
	}
	if isSnapshotContentConflict(err) && m.generation < snap.Generation {
		// A second conflict proves the helper holds this generation too. It is not
		// chased with a third round trip, but it is consumed, so the next publish
		// does not re-send it.
		m.generation = snap.Generation
	}
	return err
}

// snapshotHasScheduledPolicies reports whether the snapshot carries any
// scheduler-bound policy rule.
func snapshotHasScheduledPolicies(snap *ConfigSnapshot) bool {
	if snap == nil {
		return false
	}
	for _, policy := range snap.Policies {
		if policy.SchedulerName != "" {
			return true
		}
	}
	return false
}

// snapshotReintroducesScheduledLocked reports whether this snapshot brings
// scheduled policy back after a no-schedule era that had heartbeats
// (#15093). The previous published snapshot's scheduled presence is
// tracked in hasScheduledPolicySnapshot, which
// recordSchedulerSnapshotAppliedLocked updates on every successful apply
// (including no-schedule applies). A zero policySchedulerVersion means no
// scheduled snapshot ever succeeded, so there is no stale stamp to rebase
// and the helper's version-zero lease never expires — no pre-send.
func (m *Manager) snapshotReintroducesScheduledLocked(snap *ConfigSnapshot) bool {
	return snapshotHasScheduledPolicies(snap) && !m.hasScheduledPolicySnapshot &&
		m.policySchedulerVersion != 0
}

// sendSchedulerHeartbeatLocked bumps the publication version and sends one
// best-effort heartbeat. A refused verb (old helper) leaves the version
// bumped — the helper ignores unknown verbs without state change, and the
// next successful heartbeat reuses the version — but does not advance the
// successful-send timestamp.
func (m *Manager) sendSchedulerHeartbeatLocked() {
	if m.policySchedulerVersion < ^uint64(0) {
		m.policySchedulerVersion++
	}
	if m.policySchedulerVersion == 0 {
		m.policySchedulerVersion = 1
	}
	if err := m.requestLocked(ControlRequest{
		Type:           "scheduler_heartbeat",
		Version:        m.policySchedulerVersion,
		SuppressStatus: true,
	}, nil); err == nil {
		m.lastSchedulerHeartbeatAt = time.Now()
	}
}

// recordSchedulerSnapshotAppliedLocked seeds a fresh dataplane lease after a
// successful scheduled-policy snapshot. The extra control verb is best-effort:
// older helpers reject it, while the accepted snapshot remains successful.
func (m *Manager) recordSchedulerSnapshotAppliedLocked(snap *ConfigSnapshot) {
	hasScheduledPolicies := snapshotHasScheduledPolicies(snap)
	m.hasScheduledPolicySnapshot = hasScheduledPolicies
	if !hasScheduledPolicies {
		return
	}
	m.sendSchedulerHeartbeatLocked()
}

// recordApplySnapshotOutcomeLocked tracks whether the helper may hold content
// this Manager never saw it accept. Only a failure whose outcome is UNKNOWN
// sets it (anything but a normal pre-teardown in-band refusal: a deadline after
// the helper applied the request is the #4036 case, and a post-teardown refusal
// is #10702), and only a successful apply clears it. Normal in-band refusals
// change nothing, because the helper kept whatever it held, which is exactly as
// known or unknown as before. A deterministic-local failure
// (isKnownUnsentFailure: digest, marshal, size, unconfigured socket) likewise
// changes nothing — the helper provably received nothing, so there is no new
// uncertainty. That distinction is load-bearing for retry debt (#9642): a
// deferred-but-unpublished snapshot plus a deterministic failure must keep
// today's revert-to-old behavior, not open a latch no transport failure backs.
//
// While it is set, the publish shortcuts that infer the helper's content from
// Go's own bookkeeping stand down: PublishRouteOverlaySnapshot's content-hash
// dedup, and syncSnapshotLocked's hash dedup and generation-only catch-up. A
// lost response can land content B while m.lastSnapshot and m.lastSnapshotHash
// still describe A, so "unchanged from A" no longer means "what the helper
// holds", and skipping a publish of A would leave B enforced.
func (m *Manager) recordApplySnapshotOutcomeLocked(err error) {
	switch {
	case err == nil:
		m.applySnapshotOutcomeUnknown = false
		m.hasPublishedSnapshot = true
		m.retryDebtSince = time.Time{}
		m.lastRetryDebtWarn = time.Time{}
	case errors.Is(err, errHelperRejected):
		// Helper provably kept its prior state: no new uncertainty.
	case isKnownUnsentFailure(err):
		// Helper provably received nothing: no new uncertainty. Pre-existing
		// debt (and its timestamps) survive untouched — a deterministic retry
		// failure neither settles nor refreshes unknown state.
	default:
		// Unknown outcome (parent review round 2: stamp the debt clock on
		// EVERY mark-setting transition, not just the adopt arm — a
		// direct-producer failure later converted by a partial success
		// opens the latch with no adoption in between, and its recovery
		// log must report a real age, not the zero time).
		if !m.applySnapshotOutcomeUnknown {
			m.retryDebtSince = time.Now()
		}
		m.applySnapshotOutcomeUnknown = true
	}
}

// adoptPublishedGenerationLocked records the generation apply_snapshot actually
// carried into the snapshot the caller retains, and never lets m.generation fall
// behind it. requestApplySnapshotLocked moves a snapshot to a fresh generation
// after a content conflict, so a caller that committed the generation it BUILT
// would record one the helper refused.
func (m *Manager) adoptPublishedGenerationLocked(retained *ConfigSnapshot, published uint64) {
	retained.Generation = published
	if m.generation < published {
		m.generation = published
	}
}

// controlShutdownLatched reports whether BeginControlShutdown has run. ctrlIOMu
// is a leaf lock, so reading it while holding m.mu is safe.
func (m *Manager) controlShutdownLatched() bool {
	m.ctrlIOMu.Lock()
	defer m.ctrlIOMu.Unlock()
	return m.ctrlShutdown
}
