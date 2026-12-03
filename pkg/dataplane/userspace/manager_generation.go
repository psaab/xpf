package userspace

import (
	"errors"
	"fmt"
	"log/slog"
	"math"

	"golang.org/x/sys/unix"
)

func (m *Manager) readFIBGeneration() uint32 {
	fibGenMap := m.bpfShim.Map("fib_gen_map")
	if fibGenMap == nil {
		return 0
	}
	var (
		key uint32
		gen uint32
	)
	if err := fibGenMap.Lookup(key, &gen); err != nil {
		return 0
	}
	return gen
}

// bpfKtimeNs returns the current CLOCK_BOOTTIME in nanoseconds, matching
// the clock used by BPF's bpf_ktime_get_ns() for session Created timestamps.
func (m *Manager) bpfKtimeNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

// incGenerationSaturatingLocked advances the snapshot allocator without
// wrapping: at math.MaxUint64 it stays. m.generation therefore never wraps
// within an incarnation, which is what the #9824 strictly-above offer rests
// on (H <= m.generation+1 holds only while the counter is monotone). The one
// caller that must OFFER a fresh generation from saturated state — the #9824
// rebase — refuses allocation fail-closed instead; the recording callers
// (partial/FIB bookkeeping) go idempotent there, and republish paths offering
// m.generation+1 get a loud rollback refusal rather than a silent strand.
// Caller holds m.mu.
func (m *Manager) incGenerationSaturatingLocked() {
	if m.generation < math.MaxUint64 {
		m.generation++
	}
}

func (m *Manager) bumpGeneration() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incGenerationSaturatingLocked()
	return m.generation
}

// BumpFIBGeneration updates the BPF FIB generation counter and sends a
// lightweight FIB generation bump to the userspace helper. If kernel neighbors
// changed since the last publish, an incremental neighbor update is sent first.
// This avoids the full buildSnapshot() + apply_snapshot round-trip that was the
// primary source of control socket contention during route convergence.
//
// Error contract (#1844): a non-nil error means the helper-side
// invalidation is NOT confirmed (shim map bump or the
// bump_fib_generation control message failed) — callers with retry
// semantics (the ip-monitoring actuator's pendingFIBBump) must retry.
// The helperless / no-snapshot early returns are SUCCESS (nil): with
// no published snapshot there are no cached flow routes to invalidate,
// and the next full apply carries its own invalidation. A failed
// incremental NEIGHBOR update is deliberately NOT an error — it has
// its own retry semantics (the cached neighbor view is only advanced
// on success, so the next bump re-diffs and re-sends).
func (m *Manager) BumpFIBGeneration() (uint32, error) {
	var newGen uint32
	var shimErr error
	if m.bumpFIBGenerationHook != nil {
		newGen, shimErr = m.bumpFIBGenerationHook()
	} else {
		newGen, shimErr = m.bpfShim.BumpFIBGeneration()
	}
	// main table. Take it before m.mu so status polls, neighbor updates, and
	// publishes never wait behind it; the stamp below uses it only if the
	// config and tunnel rows it was filtered for are still current.
	prefetch := m.prefetchPMechRoutes()

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.lastSnapshot == nil || m.lastSnapshot.Config == nil {
		return newGen, nil
	}
	if m.proc == nil || m.proc.Process == nil {
		return newGen, nil
	}

	// Update the cached snapshot's FIB generation without rebuilding.
	// #10724: this bookkeeping is speculative until the helper round-trip
	// below confirms it — snapshot it so a refusal restores rather than
	// strands the generation allocator on an unpublished bump.
	prevFIB := m.lastSnapshot.FIBGeneration
	prevSnapGen := m.lastSnapshot.Generation
	prevAlloc := m.generation
	prevPublished := m.publishedSnapshot
	prevPermitEpoch := m.lastSnapshot.PermitEpoch
	prevQueueEpochs := append([]QueueEpochSnapshot(nil), m.lastSnapshot.QueueEpochs...)
	prevTunnelSnapshotGeneration := m.lastSnapshot.IpsecTunnelSnapshotGeneration
	prevTunnelRows := append([]IpsecTunnelRowSnapshot(nil), m.lastSnapshot.IpsecTunnelRows...)
	prevPMechInventory := m.lastSnapshot.PMechInventory
	m.lastSnapshot.FIBGeneration = newGen
	m.incGenerationSaturatingLocked()
	m.lastSnapshot.Generation = m.generation
	// #15216 (A29-03): a route-only bump advances lastSnapshot.Generation
	// without an apply_snapshot. If publishedSnapshot equalled the
	// pre-bump generation, the helper was enforcing exactly this
	// snapshot, and the confirmed bump below keeps enforcing the same
	// retained content at the new generation (last_snapshot_generation
	// is untouched by a FIB bump; the bump only moves the FIB view).
	// Advance publishedSnapshot with the snapshot here — mirroring
	// advanceGenerationAfterPartialUpdateLocked's #6986 guard, which
	// samples the same pre-bump equality — so the #7468 retain
	// predicate (publishedSnapshot == lastSnapshot.Generation) still
	// recognises the retained plan after a bump. Without this, a
	// same-plan commit refused in-band inside the bump-to-next-tick
	// window took the ctrl-disable path instead of the retain. When
	// publishedSnapshot was behind (a deferred publish is outstanding),
	// or an earlier outcome is unknown, leave it alone: the tick gate
	// must still see unpublished work, and unknown helper content must
	// not be marked settled. The refusal restore below reverts this
	// together with the other speculative fields, and the hash dedup
	// cannot suppress the tick either way: the hash ignores Generation
	// and the tick's publish gate is the generation inequality.
	if prevPublished == prevSnapGen && !m.applySnapshotOutcomeUnknown &&
		m.partialOutcomeUnknown == 0 {
		m.publishedSnapshot = m.generation
		m.publishXSKLivenessProvenLocked()
	}
	stampCaptureAuthorityWithRoutesNoFallback(m.lastSnapshot, m.captureEpochProvider, prefetch)

	// #1197 v4 (Codex code-review v3 #1): refresh the monitored
	// ifindex cache UNCONDITIONALLY — link recreation can happen
	// without any neighbor diff (operator unplugs cable, kernel
	// rebinds a VLAN, etc.), and a stale cache silently drops
	// events on the new ifindex until the next config commit.
	m.rebuildMonitoredIfindexes()

	// Check if kernel neighbors changed — if so, push an incremental update.
	// #1197: use forwarding-effective diff so REACHABLE↔STALE aging churn
	// doesn't trigger unnecessary publishes; filter publish payload to
	// publishable-only entries (matches userspace-dp accept rules).
	newNeighbors := m.sampleNeighborsLocked()
	// #9684: an unchanged set is re-sent while an earlier replace's outcome is unknown.
	if !neighborsEqualForwarding(m.lastSnapshot.Neighbors, newNeighbors) || m.partialSectionUnknownLocked(partialNeighbors) {
		publishable := filterPublishableNeighbors(newNeighbors)
		// #6034: stamp a fresh monotonic replace generation (see
		// RegenerateNeighborSnapshot / Manager.neighborReplaceGen).
		m.neighborReplaceGen++
		gen := m.neighborReplaceGen
		var status ProcessStatus
		if err := m.requestLocked(ControlRequest{
			Type:               "update_neighbors",
			Neighbors:          publishable,
			NeighborReplace:    true,
			NeighborGeneration: gen,
		}, &status); err != nil {
			slog.Warn("userspace: failed to publish neighbor update", "err", err)
			m.recordPartialUpdateFailureLocked(partialNeighbors, err)
		} else if neighborReplaceWasFenced(&status, gen) {
			// #6034/#9696/#10035: a present false outcome bit catches an
			// exact-match fence, while a missing bit preserves #9696's
			// nonzero-ACK mismatch fence and legacy ACK-0 success fallback.
			// This arm skips only neighbor writeback and falls through to
			// the FIB bump, whose invalidation is orthogonal.
			m.seedNeighborReplaceGenerationLocked(status.ManagerNeighborGeneration)
			slog.Warn("userspace: neighbor update not acknowledged; retaining retry debt",
				"sent_generation", gen,
				"applied_generation", status.ManagerNeighborGeneration)
		} else {
			// Only update cached neighbors after successful publish so
			// a transient failure doesn't suppress future retries.
			m.lastSnapshot.Neighbors = newNeighbors
			m.rebuildNeighborIndex() // #1197
			// #9684/#9696/#10035: after the fence arm above, this path
			// represents an explicit applied=true outcome or a legacy
			// response with ACK 0 / exact ACK equality. The explicit bit
			// closes the exact-match ambiguity; a missing bit retains the
			// additive #9696 compatibility fallback.
			if status.ManagerNeighborGeneration == 0 || status.ManagerNeighborGeneration == gen {
				m.resolvePartialOutcomesLocked(partialNeighbors)
			}
		}
	}

	// Send the lightweight FIB bump with the refreshed, exact authority
	// inventory. The Rust handler publishes this inventory with the FIB
	// validation change in one RuntimeView store.
	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{
		Type: "bump_fib_generation",
		Snapshot: &ConfigSnapshot{
			// #3767 H4: the helper now version-gates bump_fib_generation
			// exactly like apply_snapshot. Stamp the protocol version so a
			// legitimate route-only bump is accepted; an unversioned (0)
			// message is rejected as a mixed-version / corrupt client.
			Version:                       ProtocolVersion,
			FIBGeneration:                 newGen,
			IpsecTunnelSnapshotGeneration: m.lastSnapshot.IpsecTunnelSnapshotGeneration,
			IpsecTunnelRows:               append([]IpsecTunnelRowSnapshot(nil), m.lastSnapshot.IpsecTunnelRows...),
			PMechInventory:                m.lastSnapshot.PMechInventory,
		},
	}, &status); err != nil {
		// #10724: restore only when the helper's in-band refusal proves that
		// it kept its prior snapshot, or when the request is known not to
		// have been sent. A timeout/EOF/decode error has unknown outcome: the
		// helper may already have applied this bump, so retaining the proposed
		// generation prevents a later full snapshot from rolling it back.
		if errors.Is(err, errHelperRejected) || isKnownUnsentFailure(err) {
			m.lastSnapshot.FIBGeneration = prevFIB
			m.lastSnapshot.Generation = prevSnapGen
			m.generation = prevAlloc
			m.publishedSnapshot = prevPublished
			m.publishXSKLivenessProvenLocked()
			m.lastSnapshot.PermitEpoch = prevPermitEpoch
			m.lastSnapshot.QueueEpochs = prevQueueEpochs
			m.lastSnapshot.IpsecTunnelSnapshotGeneration = prevTunnelSnapshotGeneration
			m.lastSnapshot.IpsecTunnelRows = prevTunnelRows
			m.lastSnapshot.PMechInventory = prevPMechInventory
		}
		return newGen, fmt.Errorf("bump fib generation: %w", err)
	}
	// #13933: a route-only bump has no apply_snapshot afterward to refresh
	// userspace_ctrl. The helper already carries the confirmed generation in
	// its response status (snapshot.rs bump_fib sets
	// last_fib_generation before refresh_status; server/tests.rs
	// bump_fib_generation_updates_status_and_stored_snapshot asserts it), so
	// stamp the confirmed newGen here defensively and publish the ctrl row
	// from the helper's currently returned status. The shim copies
	// ctrl.fib_generation into packet metadata; without this write the
	// shim's fib_generation never moves on the route-only path and helper
	// metadata validation rejects redirected transit as FibGenerationMismatch.
	status.LastFIBGeneration = newGen
	if err := m.applyHelperStatusLocked(&status); err != nil {
		return newGen, errors.Join(shimErr, fmt.Errorf("publish userspace_ctrl after FIB generation bump: %w", err))
	}
	if committer := m.captureAuthorityCommitter; committer != nil && m.appliedSnapshot.Generation != 0 {
		committer(m.appliedSnapshot.Generation, m.lastSnapshot)
	}
	return newGen, shimErr
}

// prefetchPMechRoutes streams the main table for the next FIB bump without
// holding m.mu. It reads the retained config and tunnel rows under a brief
// lock; a bump with no tunnel rows (or no capture provider) dumps nothing.
func (m *Manager) prefetchPMechRoutes() *pmechRoutePrefetch {
	m.mu.Lock()
	if m.lastSnapshot == nil || m.lastSnapshot.Config == nil || m.proc == nil ||
		m.proc.Process == nil || m.captureEpochProvider == nil ||
		len(m.lastSnapshot.IpsecTunnelRows) == 0 {
		m.mu.Unlock()
		return nil
	}
	cfg := m.lastSnapshot.Config
	rows := append([]IpsecTunnelRowSnapshot(nil), m.lastSnapshot.IpsecTunnelRows...)
	m.mu.Unlock()
	return dumpPMechMainRoutes(cfg, rows)
}

// advanceGenerationAfterPartialUpdateLocked performs the post-publish
// bookkeeping shared by the two PARTIAL-update writebacks —
// RegenerateNeighborSnapshot (after `update_neighbors`) and
// persistResolvedFabricsLocked (after `update_fabrics`).
//
// Both mutate one slice of m.lastSnapshot and bump the generation so the
// partial-rebuild publish paths carry the mutation forward. Neither sends an
// apply_snapshot: the helper has the neighbor replace or the fabric update, not
// the full snapshot.
//
// #6986: that is why publishedSnapshot may only be advanced from a state where
// it was ALREADY at the high-water mark.
//
// Compile's pendingXSKStartup branch (manager_compile.go) deliberately stores
// m.lastSnapshot WITHOUT publishing it — the publish is deferred, not skipped —
// which leaves publishedSnapshot < lastSnapshot.Generation. That inequality is
// the level-triggered predicate the status tick uses to drive syncSnapshotLocked
// later. The old unconditional writeback here closed it:
//
//	before:  lastSnapshot.Generation = 10  publishedSnapshot = 7   (gen 10 never sent)
//	regen:   generation++ -> 11; lastSnapshot.Generation = 11; publishedSnapshot = 11
//	after:   publishedSnapshot == lastSnapshot.Generation -> the tick's gate is FALSE
//
// The deferred full snapshot — policies, routes, interfaces, NAT — was then
// never apply_snapshot'd, while the manager's bookkeeping said it had been.
//
// The guard makes that UNREPRESENTABLE rather than rarer: publishedSnapshot can
// only move from a value that already equals the high-water, so it can never
// leapfrog an unpublished generation, on any interleaving. It is not a narrower
// window — there is no window.
//
// lastSnapshotHash is gated by the SAME condition, and that is load-bearing
// rather than tidiness. The hash is a SECOND, independent kill: syncSnapshotLocked
// re-hashes m.lastSnapshot and returns without sending when it matches
// lastSnapshotHash (process_status.go). Refreshing it here from a snapshot that
// was never published would make the dedup gate suppress the publish even if the
// generation gate were open, so fixing only the generation half would leave the
// content swallowed anyway. Left stale, the hash correctly describes the last
// content the helper actually received, and the comparison then differs.
//
// When the full snapshot IS published, the behaviour is unchanged from the
// original Copilot-review rationale: advance both, so the status loop does not
// see the bumped generation as unpublished and force a redundant apply_snapshot,
// and so churn in filtered-out rows cannot leak through the hash dedup.
//
// Caller holds m.mu and has already verified m.lastSnapshot != nil.
func (m *Manager) advanceGenerationAfterPartialUpdateLocked() {
	// Sampled BEFORE the bump: after it, lastSnapshot.Generation has moved and
	// the comparison would be meaningless.
	fullSnapshotWasPublished := m.publishedSnapshot >= m.lastSnapshot.Generation
	m.incGenerationSaturatingLocked()
	m.lastSnapshot.Generation = m.generation
	if !fullSnapshotWasPublished || m.applySnapshotOutcomeUnknown {
		// A full-snapshot publish is outstanding, or an earlier full publish
		// (or partial update) left helper content unknown (#9642 / #9520 /
		// #9684). Leave publishedSnapshot and lastSnapshotHash alone so the
		// status tick still sees work to do — and so the publish it eventually
		// makes carries THIS partial update too, since it reads the same
		// m.lastSnapshot. Advancing published here would mark unknown content
		// settled and close the republish gate.
		return
	}
	m.publishedSnapshot = m.lastSnapshot.Generation
	m.publishXSKLivenessProvenLocked()
	if h, ok := snapshotContentHash(m.lastSnapshot); ok {
		m.lastSnapshotHash = h
	}
}
