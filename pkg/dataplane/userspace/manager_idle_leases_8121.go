package userspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"
)

// idleLeaseImportChunkBudgetBytes20199 caps the serialized byte size of one
// `import_idle_leases` control request (#20199). Half the 64 MiB control cap
// mirrors Rust's LEASE_EXPORT_PAGE_BUDGET so a full 16 MiB binary cluster sync
// frame whose JSON expansion exceeds 64 MiB is split into additive chunks
// instead of failing pre-dial.
const idleLeaseImportChunkBudgetBytes20199 = MaxControlRequestBytes / 2

// idleLeaseImportChunkBudget is production-equal to
// idleLeaseImportChunkBudgetBytes20199; unit tests in package userspace may
// temporarily lower it to test multi-chunk splitting without multi-MiB frames.
var idleLeaseImportChunkBudget = idleLeaseImportChunkBudgetBytes20199

// ErrPersistentNatLeaseScopeProtocolIncompatible means the helper has not
// proved that it understands the persistent-lease routing scope and
// permission fields. Lease export/import are live control verbs, so these
// paths fail closed when status is unavailable or unobserved.
var ErrPersistentNatLeaseScopeProtocolIncompatible = errors.New(
	"userspace persistent NAT lease protocol incompatible")

// maxPersistentNatGenerationJump14580 bounds how far one forwarded clear may
// advance a KNOWN peer's durable generation watermark (#14580). Genuine peers
// advance by exactly one per authoritative clear; 1024 leaves generous room
// for clears this node missed while partitioned, without letting one forged
// fence (e.g. MaxUint64) discard every genuine batch below it forever.
const maxPersistentNatGenerationJump14580 = 1024

// persistentNatStaleBatchDrops counts lease batches dropped as stale against
// the durable peer-generation watermark in ImportPersistentNatLeaseBatch
// (#14580). The drop used to be silent; surfaced for tests/operator tooling.
var persistentNatStaleBatchDrops atomic.Uint64

// PersistentNatStaleBatchDrops reports the process-lifetime stale-batch drop
// count (#14580).
func PersistentNatStaleBatchDrops() uint64 { return persistentNatStaleBatchDrops.Load() }

// persistentNatGenerationJumpsRejected counts forwarded clears refused for
// jumping a known peer's watermark implausibly far (#14580).
var persistentNatGenerationJumpsRejected atomic.Uint64

// PersistentNatGenerationJumpsRejected reports the process-lifetime count of
// refused generation jumps (#14580).
func PersistentNatGenerationJumpsRejected() uint64 {
	return persistentNatGenerationJumpsRejected.Load()
}

func (m *Manager) ensurePersistentNatLeaseProtocolLocked(required int, feature string) error {
	if m.helperStatusObserved &&
		m.lastStatus.ConfigSnapshotProtocolVersion >= required {
		return nil
	}

	var status ProcessStatus
	if err := m.requestLocked(ControlRequest{Type: "status"}, &status); err != nil {
		return fmt.Errorf("%w: could not verify helper protocol before lease request: %v",
			ErrPersistentNatLeaseScopeProtocolIncompatible, err)
	}
	m.recordHelperStatusLocked(&status)
	if status.ConfigSnapshotProtocolVersion < required {
		return fmt.Errorf(
			"%w: helper protocol version %d is below required %d for persistent-NAT lease %s",
			ErrPersistentNatLeaseScopeProtocolIncompatible,
			status.ConfigSnapshotProtocolVersion,
			required,
			feature,
		)
	}
	return nil
}

func (m *Manager) ensurePersistentNatLeasePermissionProtocolLocked() error {
	// #17099: the typed-pool floor (v77) subsumes mint-from-zone (v75),
	// paging-independent lease identity fields, and every earlier lease
	// floor. A v76 helper would drop pool_kind/nat64_prefix/nat64_scope
	// and the helper would fall back to the positional string parse —
	// misrouting a same-named source pool and collapsing scoped
	// same-/96 NAT64 tenants — so lease export/import refuse it.
	return m.ensurePersistentNatLeaseProtocolLocked(
		MinProtocolPersistentNatLeaseTypedPool, "typed pool identity")
}

func (m *Manager) ensurePersistentNatLeaseTypedPoolProtocolLocked() error {
	return m.ensurePersistentNatLeaseProtocolLocked(
		MinProtocolPersistentNatLeaseTypedPool, "typed pool identity")
}

// ensurePersistentNatLeasePagingProtocolLocked gates the two lease
// EXPORTS on a helper that pages them (#16589). Below v71 the helper
// ignores lease_export and answers the whole population in one
// response, which the bounded reader refuses past 64 MiB — so the
// export must fail closed BEFORE the request rather than deliver
// nothing after it. Imports are not gated here: their request size
// is caller-controlled and already bounded.
func (m *Manager) ensurePersistentNatLeasePagingProtocolLocked() error {
	return m.ensurePersistentNatLeaseProtocolLocked(
		MinProtocolPersistentNatLeasePaging, "paged lease export")
}

// maxLeaseExportPages16589 bounds one paged export's page count. At
// the helper's 8192-row page ceiling this covers 16M leases — far
// past any per-pool tracked-flow cap summed over realistic pools —
// while still terminating a helper that repeats a continuation.
const maxLeaseExportPages16589 = 2048

// pagedLeaseExport16589 drives one paged lease export to completion.
// fetch issues ONE page request for the given cursor. The sequence
// fails closed on a repeated/empty-with-more continuation, on more
// than maxLeaseExportPages16589 pages, or on any page error — a
// partial population is never returned as if complete.
func pagedLeaseExport16589[T any](
	fetch func(cursor string) (page []T, more bool, continuation string, err error),
) ([]T, error) {
	var all []T
	seen := map[string]struct{}{}
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxLeaseExportPages16589 {
			return nil, fmt.Errorf("lease export did not terminate after %d pages", maxLeaseExportPages16589)
		}
		rows, more, next, err := fetch(cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if !more {
			if next != "" {
				return nil, errors.New("lease export complete with continuation")
			}
			return all, nil
		}
		if next == "" {
			return nil, errors.New("lease export incomplete without continuation")
		}
		if _, dup := seen[next]; dup {
			return nil, fmt.Errorf("lease export repeated continuation %q", next)
		}
		seen[next] = struct{}{}
		cursor = next
	}
}

func validatePersistentNatRemotes(remotes []PersistentNatRemote) error {
	if len(remotes) > MaxPersistentNatLeaseRemotes {
		return fmt.Errorf("permission list has %d remotes; maximum is %d",
			len(remotes), MaxPersistentNatLeaseRemotes)
	}
	for i, remote := range remotes {
		addr, err := netip.ParseAddr(remote.IP)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("permission remote %d has invalid IP %q", i, remote.IP)
		}
	}
	return nil
}

func validateIdleLeaseScopes(leases []IdleLeaseWire) error {
	for i, lease := range leases {
		if lease.RoutingScope == nil {
			return fmt.Errorf(
				"%w: helper returned idle lease %d without routing_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if lease.EgressScope == nil {
			return fmt.Errorf(
				"%w: helper returned idle lease %d without egress_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if err := validatePersistentNatRemotes(lease.PermittedRemotes); err != nil {
			return fmt.Errorf("%w: helper returned idle lease %d with invalid permissions: %v",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i, err)
		}
	}
	return nil
}

func validateDisplayLeaseScopes(leases []DisplayLeaseWire) error {
	for i, lease := range leases {
		if lease.RoutingScope == nil {
			return fmt.Errorf(
				"%w: helper returned display lease %d without routing_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if lease.EgressScope == nil {
			return fmt.Errorf(
				"%w: helper returned display lease %d without egress_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if err := validatePersistentNatRemotes(lease.PermittedRemotes); err != nil {
			return fmt.Errorf("%w: helper returned display lease %d with invalid permissions: %v",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i, err)
		}
	}
	return nil
}

// #8121: idle persistent-NAT lease export/import over the helper control
// socket.
//
// All lease calls set SuppressStatus. The control socket is shared with the
// 1/s status poll, HA session sync, session installs, snapshot sync and
// forwarding sync, and CLAUDE.md is explicit that a new caller at >1/s starves
// session installs during bulk sync. These run on a slow cadence (see the
// daemon's lease ticker) and have no use for a status blob, so the request
// itself neither asks for one nor pays to carry it back. The compatibility
// fence may issue one status probe when no observed helper version is cached;
// subsequent calls use that observation.

// ExportIdleLeases returns locally-exportable persistent-NAT leases that have
// no live flows but remain inside their persistence timeout. Standby imports
// remain filtered until primary RG activation promotes them to local ownership.
func (m *Manager) ExportIdleLeases() ([]IdleLeaseWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exportIdleLeasesLocked()
}

func (m *Manager) exportIdleLeasesLocked() ([]IdleLeaseWire, error) {
	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	if err := m.ensurePersistentNatLeasePermissionProtocolLocked(); err != nil {
		return nil, err
	}
	if err := m.ensurePersistentNatLeasePagingProtocolLocked(); err != nil {
		return nil, err
	}
	leases, err := pagedLeaseExport16589(func(cursor string) ([]IdleLeaseWire, bool, string, error) {
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:           "export_idle_leases",
			SuppressStatus: true,
			LeaseExport:    &LeaseExportRequest{Paged: true, Cursor: cursor},
		})
		if err != nil {
			return nil, false, "", err
		}
		if err := validateIdleLeaseScopes(resp.IdleLeases); err != nil {
			return nil, false, "", err
		}
		return resp.IdleLeases, resp.LeaseExportMore, resp.LeaseExportContinuation, nil
	})
	if err != nil {
		return nil, err
	}
	return leases, nil
}

// ExportPersistentNatLeaseBatch pairs the lease snapshot with the durable
// sender origin/generation. Both are captured under m.mu so a clear cannot
// stamp a pre-clear lease snapshot with its post-clear generation.
func (m *Manager) ExportPersistentNatLeaseBatch() (PersistentNatLeaseBatch, error) {
	m.persistentNatImportMu.Lock()
	defer m.persistentNatImportMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadPersistentNatLeaseGenerationLocked(); err != nil {
		return PersistentNatLeaseBatch{}, err
	}
	if err := m.finishPendingPersistentNatClearLocked(); err != nil {
		return PersistentNatLeaseBatch{}, err
	}
	leases, err := m.exportIdleLeasesLocked()
	if err != nil {
		return PersistentNatLeaseBatch{}, err
	}
	state := m.persistentNatLeaseGeneration
	return PersistentNatLeaseBatch{
		OriginID:   state.OriginID,
		Generation: state.Generation,
		Leases:     leases,
	}, nil
}

// ImportPersistentNatLeaseBatch applies one peer-originated set. A newer
// durable generation is a clear barrier: persist it before clearing local
// allocator state, then import the new-generation records. Older peer
// generations are rejected indefinitely; local-clear equal-generation fences
// are bounded to protect against delayed pre-clear snapshots without starving
// peers that continue advertising at an unchanged generation.
func (m *Manager) ImportPersistentNatLeaseBatch(batch PersistentNatLeaseBatch) error {
	if !validPersistentNatLeaseOrigin11486(batch.OriginID) {
		return errors.New("persistent-NAT lease batch has invalid origin identity")
	}
	for i, lease := range batch.Leases {
		if lease.RoutingScope == nil {
			return fmt.Errorf(
				"%w: imported lease %d has no routing_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if lease.EgressScope == nil {
			return fmt.Errorf(
				"%w: imported lease %d has no egress_scope",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i)
		}
		if err := validatePersistentNatRemotes(lease.PermittedRemotes); err != nil {
			return fmt.Errorf("%w: imported lease %d has invalid permissions: %v",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i, err)
		}
	}
	// #20786: plan and single-encode bounded chunks from immutable inputs
	// BEFORE taking m.mu so large imports never hold Manager.mu across
	// json.Marshal or double-encode every lease.
	var planned []plannedIdleLeaseChunk
	if len(batch.Leases) > 0 {
		if m.idleLeasePlanHook != nil {
			m.idleLeasePlanHook()
		}
		var err error
		planned, err = planIdleLeaseImportChunks20786(batch.Leases, true, idleLeaseImportChunkBudget)
		if err != nil {
			slog.Warn("userspace: failed to plan persistent-NAT idle lease import",
				"leases", len(batch.Leases), "err", err)
			return err
		}
	}

	m.persistentNatImportMu.Lock()
	defer m.persistentNatImportMu.Unlock()

	m.mu.Lock()
	if err := m.loadPersistentNatLeaseGenerationLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	state := clonePersistentNatLeaseGenerationState11486(m.persistentNatLeaseGeneration)
	if batch.OriginID == state.OriginID {
		m.mu.Unlock()
		return errors.New("refusing persistent-NAT lease batch from local origin")
	}
	now := m.persistentNatLeaseNowLocked()
	if m.prunePersistentNatLocalClearFencesLocked(state, now) {
		if err := m.storePersistentNatLeaseGenerationLocked(state); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	if clearGeneration, cleared := state.LocalClearRemoteGenerations[batch.OriginID]; cleared &&
		batch.Generation <= clearGeneration {
		if m.persistentNatLocalClearDropLoggedAt == nil {
			m.persistentNatLocalClearDropLoggedAt = make(map[string]time.Time)
		}
		lastLogged := m.persistentNatLocalClearDropLoggedAt[batch.OriginID]
		if lastLogged.IsZero() || now.Sub(lastLogged) >= persistentNatLocalClearFenceLifetime {
			slog.Warn("persistent-NAT lease batch rejected by temporary local-clear fence; peer leases may resume after the fence expires or a newer generation arrives",
				"origin", batch.OriginID, "generation", batch.Generation,
				"clear_generation", clearGeneration, "expires_at",
				time.Unix(0, state.LocalClearRemoteGenerationEnds[batch.OriginID]).UTC(),
				"issue", "#13909")
			m.persistentNatLocalClearDropLoggedAt[batch.OriginID] = now
		}
		m.mu.Unlock()
		return nil
	}
	if generation, ok := state.RemoteGenerations[batch.OriginID]; ok && batch.Generation < generation {
		// #14580: this drop used to be silent (`return nil`), which is what
		// made a poisoned watermark invisible. Count and rate-limited-log it
		// like the #13909 local-clear fence above.
		persistentNatStaleBatchDrops.Add(1)
		if m.persistentNatStaleDropLoggedAt == nil {
			m.persistentNatStaleDropLoggedAt = make(map[string]time.Time)
		}
		lastLogged := m.persistentNatStaleDropLoggedAt[batch.OriginID]
		if lastLogged.IsZero() || now.Sub(lastLogged) >= persistentNatLocalClearFenceLifetime {
			slog.Warn("persistent-NAT lease batch dropped as stale against durable peer-generation watermark",
				"origin", batch.OriginID, "generation", batch.Generation,
				"watermark", generation, "drops_total", persistentNatStaleBatchDrops.Load(),
				"issue", "#14580")
			m.persistentNatStaleDropLoggedAt[batch.OriginID] = now
		}
		m.mu.Unlock()
		return nil
	}
	generation, known := state.RemoteGenerations[batch.OriginID]
	if known && batch.Generation > generation {
		if batch.Generation-generation > maxPersistentNatGenerationJump14580 {
			persistentNatGenerationJumpsRejected.Add(1)
			slog.Warn("persistent-NAT lease batch generation jump refused",
				"origin", batch.OriginID, "generation", batch.Generation,
				"watermark", generation, "max_jump", maxPersistentNatGenerationJump14580,
				"jumps_rejected_total", persistentNatGenerationJumpsRejected.Load(),
				"issue", "#14963")
			m.mu.Unlock()
			return fmt.Errorf("persistent-NAT lease batch generation %d jumps implausibly from observed %d", batch.Generation, generation)
		}
	} else if !known && len(state.RemoteGenerations) >= maxPersistentNatGenerationPeers11486 {
		m.mu.Unlock()
		return errors.New("persistent-NAT lease generation peer limit reached")
	}
	if !known && batch.Generation == 0 {
		state = clonePersistentNatLeaseGenerationState11486(state)
		state.RemoteGenerations[batch.OriginID] = 0
		if err := m.storePersistentNatLeaseGenerationLocked(state); err != nil {
			m.mu.Unlock()
			return err
		}
	} else if !known || batch.Generation > generation {
		state = clonePersistentNatLeaseGenerationState11486(state)
		state.RemoteGenerations[batch.OriginID] = batch.Generation
		state.PendingRemote[batch.OriginID] = true
		delete(state.LocalClearRemoteGenerations, batch.OriginID)
		delete(state.LocalClearRemoteGenerationEnds, batch.OriginID)
		if err := m.storePersistentNatLeaseGenerationLocked(state); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	if err := m.finishPendingPersistentNatClearLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	if len(planned) == 0 {
		m.mu.Unlock()
		return nil
	}
	if err := m.ensurePersistentNatLeasePermissionProtocolLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	if m.controlLockedTransportHook == nil && m.proc == nil {
		m.mu.Unlock()
		return errors.New("userspace dataplane helper not running")
	}
	startProcGen := m.procGen
	controlSocket := m.cfg.ControlSocket
	hasTransportHook := m.controlLockedTransportHook != nil
	m.mu.Unlock()

	return m.sendPlannedIdleLeaseChunksOffLock(planned, len(batch.Leases), true, startProcGen, controlSocket, hasTransportHook, batch.OriginID, batch.Generation)
}

// prunePersistentNatLocalClearFencesLocked drops fences that have reached
// their bounded replay-protection interval or have been superseded by a newer
// durable generation. Caller holds m.mu.
func (m *Manager) prunePersistentNatLocalClearFencesLocked(state persistentNatLeaseGenerationState, now time.Time) bool {
	changed := false
	for origin, generation := range state.LocalClearRemoteGenerations {
		expiresAt := state.LocalClearRemoteGenerationEnds[origin]
		remoteGeneration := state.RemoteGenerations[origin]
		if now.UnixNano() >= expiresAt || remoteGeneration > generation {
			delete(state.LocalClearRemoteGenerations, origin)
			delete(state.LocalClearRemoteGenerationEnds, origin)
			changed = true
		}
	}
	return changed
}

// ImportIdleLeases imports leases at the local helper boundary. Cluster sync
// callers must use ImportPersistentNatLeaseBatch so a missing generation can
// never bypass the durable revocation watermark.
func (m *Manager) ImportIdleLeases(leases []IdleLeaseWire) error {
	if len(leases) == 0 {
		return nil
	}
	m.persistentNatImportMu.Lock()
	defer m.persistentNatImportMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.importIdleLeasesLocked(leases)
}

func (m *Manager) importIdleLeasesLocked(leases []IdleLeaseWire) error {
	if m.proc == nil {
		return errors.New("userspace dataplane helper not running")
	}
	if err := validateIdleLeaseScopes(leases); err != nil {
		return err
	}
	for i, lease := range leases {
		if err := validatePersistentNatRemotes(lease.PermittedRemotes); err != nil {
			return fmt.Errorf("%w: imported lease %d has invalid permissions: %v",
				ErrPersistentNatLeaseScopeProtocolIncompatible, i, err)
		}
	}
	if err := m.ensurePersistentNatLeasePermissionProtocolLocked(); err != nil {
		return err
	}
	return m.sendImportIdleLeasesChunkedLocked(leases, false)
}

type plannedIdleLeaseChunk struct {
	leases []IdleLeaseWire
	body   []byte
}

// planIdleLeaseImportChunks20786 serializes each IdleLeaseWire ONCE and
// assembles bounded JSON ControlRequest bodies ready for direct socket
// transmission without double json.Marshal (#20199, #20786).
func planIdleLeaseImportChunks20786(leases []IdleLeaseWire, clearGenValidated bool, budget int) ([]plannedIdleLeaseChunk, error) {
	if len(leases) == 0 {
		return nil, nil
	}
	if budget <= 0 || budget > MaxControlRequestBytes {
		budget = MaxControlRequestBytes
	}
	var prefix []byte
	if clearGenValidated {
		prefix = []byte(`{"type":"import_idle_leases","suppress_status":true,"clear_generation_validated":true,"idle_leases":[`)
	} else {
		prefix = []byte(`{"type":"import_idle_leases","suppress_status":true,"idle_leases":[`)
	}
	suffix := []byte(`]}`)
	envBytes := len(prefix) + len(suffix)

	var chunks []plannedIdleLeaseChunk
	var buf bytes.Buffer
	start := 0
	flush := func(end int) {
		if end <= start {
			return
		}
		buf.Write(suffix)
		body := make([]byte, buf.Len())
		copy(body, buf.Bytes())
		chunks = append(chunks, plannedIdleLeaseChunk{
			leases: leases[start:end],
			body:   body,
		})
		buf.Reset()
		start = end
	}

	for i := range leases {
		item, err := json.Marshal(&leases[i])
		if err != nil {
			return nil, fmt.Errorf("marshal idle lease %d: %w", i, err)
		}
		itemBytes := len(item)
		if envBytes+itemBytes > MaxControlRequestBytes {
			return nil, &knownUnsentError{
				msg: fmt.Sprintf(
					"single idle lease record %d is %d bytes (envelope %d), exceeding control cap %d",
					i, itemBytes, envBytes, MaxControlRequestBytes),
				cause: errControlRequestTooLarge,
			}
		}
		if buf.Len() == 0 {
			buf.Write(prefix)
			buf.Write(item)
			continue
		}
		// Existing chunk has at least one item; check if adding "," + item + suffix exceeds budget.
		if buf.Len()+1+itemBytes+len(suffix) > budget {
			flush(i)
			buf.Write(prefix)
			buf.Write(item)
			continue
		}
		buf.WriteByte(',')
		buf.Write(item)
	}
	flush(len(leases))
	return chunks, nil
}

// splitIdleLeaseImportChunks20199 partitions leases into contiguous slices
// whose JSON ControlRequest fits within budget (never exceeding
// MaxControlRequestBytes) (#20199).
func splitIdleLeaseImportChunks20199(leases []IdleLeaseWire, clearGenValidated bool, budget int) ([][]IdleLeaseWire, error) {
	planned, err := planIdleLeaseImportChunks20786(leases, clearGenValidated, budget)
	if err != nil {
		return nil, err
	}
	out := make([][]IdleLeaseWire, len(planned))
	for i := range planned {
		out[i] = planned[i].leases
	}
	return out, nil
}

func (m *Manager) sendPlannedIdleLeaseChunksOffLock(
	chunks []plannedIdleLeaseChunk,
	totalLeases int,
	clearGenValidated bool,
	startProcGen uint64,
	controlSocket string,
	hasTransportHook bool,
	originID string,
	batchGen uint64,
) error {
	for idx, chunk := range chunks {
		if idx > 0 {
			m.mu.Lock()
			valid := (hasTransportHook || m.proc != nil) &&
				m.procGen == startProcGen && m.cfg.ControlSocket == controlSocket
			if valid && originID != "" {
				if cur, ok := m.persistentNatLeaseGeneration.RemoteGenerations[originID]; ok && batchGen < cur {
					valid = false
				}
				if clearGen, cleared := m.persistentNatLeaseGeneration.LocalClearRemoteGenerations[originID]; cleared && batchGen <= clearGen {
					valid = false
				}
			}
			m.mu.Unlock()
			if !valid {
				return errors.New("persistent-NAT idle lease import helper/generation changed mid-batch")
			}
		}
		_, err := m.requestDetailedAtSocket(ControlRequest{
			Type:                     "import_idle_leases",
			SuppressStatus:           true,
			IdleLeases:               chunk.leases,
			ClearGenerationValidated: clearGenValidated,
		}, controlSocket, chunk.body)
		if err != nil {
			slog.Warn("userspace: persistent-NAT idle lease import chunk failed",
				"chunk", idx+1, "chunks", len(chunks), "chunk_leases", len(chunk.leases),
				"total_leases", totalLeases, "err", err)
			return err
		}
	}
	return nil
}

func (m *Manager) sendImportIdleLeasesChunkedLocked(leases []IdleLeaseWire, clearGenValidated bool) error {
	chunks, err := planIdleLeaseImportChunks20786(leases, clearGenValidated, idleLeaseImportChunkBudget)
	if err != nil {
		slog.Warn("userspace: failed to chunk persistent-NAT idle lease import",
			"leases", len(leases), "err", err)
		return err
	}
	for idx, chunk := range chunks {
		_, err := m.requestDetailedAtSocket(ControlRequest{
			Type:                     "import_idle_leases",
			SuppressStatus:           true,
			IdleLeases:               chunk.leases,
			ClearGenerationValidated: clearGenValidated,
		}, m.cfg.ControlSocket, chunk.body)
		if err != nil {
			slog.Warn("userspace: persistent-NAT idle lease import chunk failed",
				"chunk", idx+1, "chunks", len(chunks), "chunk_leases", len(chunk.leases),
				"total_leases", len(leases), "err", err)
			return err
		}
	}
	return nil
}

// ExportPersistentLeaseDisplay returns every persistent-NAT lease this node
// would HONOUR — the allocator's own reuse predicate, `active_flows > 0 ||
// expires_at_ns > now_ns` — for the SHOW table (#8615).
//
// This is the read ExportIdleLeases cannot be: that one is filtered to the IDLE
// population because it feeds the HA sync path, where carrying a live-flow count
// is forbidden. This verb feeds a display only, travels on its own record type,
// and has no import counterpart.
//
// Same SuppressStatus discipline and same slow cadence as the calls above — the
// caller is the 30s show-table refresher, not an interactive path.
func (m *Manager) ExportPersistentLeaseDisplay() ([]DisplayLeaseWire, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.proc == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	if err := m.ensurePersistentNatLeaseTypedPoolProtocolLocked(); err != nil {
		return nil, err
	}
	if err := m.ensurePersistentNatLeasePagingProtocolLocked(); err != nil {
		return nil, err
	}
	rows, err := pagedLeaseExport16589(func(cursor string) ([]DisplayLeaseWire, bool, string, error) {
		resp, err := m.requestDetailedLocked(ControlRequest{
			Type:           "export_persistent_lease_display",
			SuppressStatus: true,
			LeaseExport:    &LeaseExportRequest{Paged: true, Cursor: cursor},
		})
		page, err := displayLeasesFromResponse(resp, err)
		if err != nil {
			return nil, false, "", err
		}
		if err := validateDisplayLeaseScopes(page); err != nil {
			return nil, false, "", err
		}
		return page, resp.LeaseExportMore, resp.LeaseExportContinuation, nil
	})
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// ErrPersistentLeaseDisplayUnsupported means the running helper predates #8615
// and does not implement the display verb. The caller degrades to
// ExportIdleLeases, which answers the same question for the IDLE population
// only.
//
// A distinct sentinel rather than a generic error because the two outcomes have
// different remedies AND different truth: "this helper is older, you are seeing
// the idle half" is a degraded but honest table, while a genuine failure must
// leave the previous snapshot standing rather than assert an emptiness nobody
// observed (#8607).
var ErrPersistentLeaseDisplayUnsupported = errors.New(
	"userspace helper does not support export_persistent_lease_display")

// displayLeasesFromResponse is the classification half, extracted from the
// request path for the reason sessionCountersFromResponse states: the request
// path has no test seam, and an inline choice cannot be bound by a test.
//
// An UNSUPPORTED verb must not become an empty result. Returning `nil, nil` for
// an old helper would tell the refresher "this node holds no bindings", which
// renders as "No persistent NAT bindings" — the exact false statement #8607
// exists to remove, now produced by the fix for #8615.
func displayLeasesFromResponse(resp ControlResponse, err error) ([]DisplayLeaseWire, error) {
	if err != nil {
		if isUnknownVerbError(err) {
			return nil, ErrPersistentLeaseDisplayUnsupported
		}
		return nil, err
	}
	return resp.DisplayLeases, nil
}

// ClearPersistentNATLeases revokes every lease in the authoritative helper
// allocator (#10784) and advances the durable outbound clear generation.
func (m *Manager) ClearPersistentNATLeases() (uint64, error) {
	count, _, _, err := m.ClearPersistentNATLeasesWithGeneration("", 0)
	return count, err
}

// ClearPersistentNATLeasesWithGeneration applies a local clear and, when
// supplied, records the peer's clear generation as a durable replay floor.
// The pending marker is fsynced before the helper mutation; retries complete
// that clear before any leases can be exported or imported.
func (m *Manager) ClearPersistentNATLeasesWithGeneration(peerOrigin string, peerGeneration uint64) (uint64, string, uint64, error) {
	// #20786: serialize clear barriers against off-lock chunked
	// ImportPersistentNatLeaseBatch so a clear can never finish ahead of an
	// in-flight import whose remaining chunks would resurrect revoked leases.
	// Canonical lock order: persistentNatImportMu -> m.mu.
	m.persistentNatImportMu.Lock()
	defer m.persistentNatImportMu.Unlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil {
		return 0, "", 0, errors.New("userspace dataplane helper not running")
	}
	if peerOrigin != "" && (!validPersistentNatLeaseOrigin11486(peerOrigin)) {
		return 0, "", 0, errors.New("peer persistent-NAT clear has invalid origin identity")
	}
	if err := m.loadPersistentNatLeaseGenerationLocked(); err != nil {
		return 0, "", 0, err
	}
	state := clonePersistentNatLeaseGenerationState11486(m.persistentNatLeaseGeneration)
	if peerOrigin != "" && peerOrigin == state.OriginID {
		return 0, "", 0, errors.New("peer persistent-NAT clear origin matches local origin")
	}
	if peerOrigin != "" {
		// #14580 defense-in-depth: a forwarded clear may advance a KNOWN
		// peer's watermark by at most maxPersistentNatGenerationJump14580
		// generations. Genuine peers advance by exactly one per clear, so a
		// larger jump is a forged or corrupted fence; persisting it would
		// silently discard every genuine batch below it (the pre-fix
		// MaxUint64 poison). An UNSEEN origin's first clear is accepted at
		// any generation: there is no watermark to jump from, and rejecting
		// it would break first contact with a long-lived peer.
		if old, seen := state.RemoteGenerations[peerOrigin]; seen &&
			peerGeneration > old && peerGeneration-old > maxPersistentNatGenerationJump14580 {
			persistentNatGenerationJumpsRejected.Add(1)
			slog.Warn("persistent-NAT peer clear generation jump refused",
				"origin", peerOrigin, "generation", peerGeneration,
				"watermark", old, "max_jump", maxPersistentNatGenerationJump14580,
				"jumps_rejected_total", persistentNatGenerationJumpsRejected.Load(),
				"issue", "#14580")
			return 0, "", 0, fmt.Errorf("peer persistent-NAT clear generation %d jumps implausibly from observed %d", peerGeneration, old)
		}
	}
	// A clear revokes all locally held leases. During the bounded replay
	// window, fence each known peer at its observed generation so delayed
	// same-generation batches cannot restore pre-clear state. Exempt a
	// forwarded peer clear only when it advances that peer's generation;
	// that newer generation can carry genuinely post-clear leases.
	now := m.persistentNatLeaseNowLocked()
	m.prunePersistentNatLocalClearFencesLocked(state, now)
	for origin, generation := range state.RemoteGenerations {
		if origin == peerOrigin && peerGeneration > generation {
			delete(state.LocalClearRemoteGenerations, origin)
			delete(state.LocalClearRemoteGenerationEnds, origin)
			continue
		}
		state.LocalClearRemoteGenerations[origin] = generation
		state.LocalClearRemoteGenerationEnds[origin] = now.Add(persistentNatLocalClearFenceLifetime).UnixNano()
	}
	if state.Generation == ^uint64(0) {
		return 0, "", 0, errors.New("persistent-NAT clear generation exhausted")
	}
	state.Generation++
	state.PendingLocalClear = true
	if peerOrigin != "" {
		old, seen := state.RemoteGenerations[peerOrigin]
		if !seen && len(state.RemoteGenerations) >= maxPersistentNatGenerationPeers11486 {
			return 0, "", 0, errors.New("persistent-NAT lease generation peer limit reached")
		}
		if !seen || peerGeneration > old {
			state.RemoteGenerations[peerOrigin] = peerGeneration
			state.PendingRemote[peerOrigin] = true
		}
	}
	if err := m.storePersistentNatLeaseGenerationLocked(state); err != nil {
		return 0, "", 0, err
	}
	count, err := m.clearPersistentNatLeasesLocked()
	if err != nil {
		return 0, "", 0, err
	}
	state = clonePersistentNatLeaseGenerationState11486(m.persistentNatLeaseGeneration)
	state.PendingLocalClear = false
	for origin := range state.PendingRemote {
		state.PendingRemote[origin] = false
	}
	if err := m.storePersistentNatLeaseGenerationLocked(state); err != nil {
		return count, state.OriginID, state.Generation, err
	}
	return count, state.OriginID, state.Generation, nil
}

func (m *Manager) clearPersistentNatLeaseGenerationPendingLocked(state persistentNatLeaseGenerationState) bool {
	if state.PendingLocalClear {
		return true
	}
	for _, pending := range state.PendingRemote {
		if pending {
			return true
		}
	}
	return false
}

func (m *Manager) finishPendingPersistentNatClearLocked() error {
	state := m.persistentNatLeaseGeneration
	if !m.clearPersistentNatLeaseGenerationPendingLocked(state) {
		return nil
	}
	if m.proc == nil {
		return errors.New("userspace dataplane helper not running")
	}
	if _, err := m.clearPersistentNatLeaseHelperLocked(); err != nil {
		return err
	}
	state = clonePersistentNatLeaseGenerationState11486(m.persistentNatLeaseGeneration)
	state.PendingLocalClear = false
	for origin := range state.PendingRemote {
		state.PendingRemote[origin] = false
	}
	return m.storePersistentNatLeaseGenerationLocked(state)
}

func (m *Manager) clearPersistentNatLeasesLocked() (uint64, error) {
	resp, err := m.clearPersistentNatLeaseHelperLocked()
	if err != nil {
		return 0, err
	}
	return resp.PersistentNatLeaseCount, nil
}

func (m *Manager) clearPersistentNatLeaseHelperLocked() (ControlResponse, error) {
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           "clear_persistent_nat_leases",
		SuppressStatus: true,
	})
	if err != nil {
		return ControlResponse{}, fmt.Errorf("clear authoritative persistent NAT leases: %w", err)
	}
	return resp, nil
}
