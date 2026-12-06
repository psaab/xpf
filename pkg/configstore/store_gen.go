package configstore

import (
	"errors"
	"fmt"

	"github.com/psaab/xpf/pkg/config"
)

// ErrCandidateGenerationConflict is returned by the generation-bound commit
// entry points (CommitWithDescriptionGen / CommitConfirmedGen) when the
// candidate configuration changed between the caller's snapshot+pre-flight and
// the promotion attempt (#5848). It is a sentinel so callers can errors.Is it
// and RETRY the whole snapshot→pre-flight→commit against the new generation
// instead of promoting a candidate the external pre-flight never examined.
var ErrCandidateGenerationConflict = errors.New(
	"candidate configuration changed during commit preparation (generation conflict); re-validate and retry")

// bumpCandidateGenLocked advances the candidate generation token. It MUST be
// called under s.mu.Lock at EVERY site that changes the candidate tree's
// identity or content: the public candidate MUTATORS (set/delete/deactivate/
// activate/copy/rename/insert/annotate/load-override/load-merge/load-set,
// rollback), the config-mode transitions (enter/exit/reclaim/force-exit), the
// peer-sync + confirm-recovery + authoritative-load resets, and the post-commit
// candidate reset. Missing a site would let a candidate change slip past the
// generation guard.
//
// Test coverage is layered, not a single exhaustive table:
//   - TestCandidateGenerationBumps drives every PUBLIC candidate mutator and
//     asserts each advances the token;
//   - TestCandidateGenerationBumpsOnEnterExit covers the config-mode
//     transitions, and the commit/commit-confirmed/rollback tests exercise the
//     post-commit and rollback reset bumps;
//   - the remaining internal reset sites (peer-sync, confirm-recovery,
//     reclaim/force-exit) are guarded by the structural invariant that every
//     `s.candidate = …` reassignment is immediately followed by a bump —
//     verified by code audit — plus the generation-conflict tests that would
//     fail if a reset silently kept a stale token.
//
// bumpCandidateGenLocked advances the generation for a candidate replacement
// or discard. Only the currently edited candidate lineage is retired; older
// committed generations remain available to their apply transactions.
func (s *Store) bumpCandidateGenLocked() {
	old := s.candidateGen
	delete(s.pendingRenameAncestry, old)
	s.candidateGen++
}

// bumpCandidatePromotionLocked advances the candidate generation after a
// successful promotion. The pre-promotion generation's lineage is consumed by
// the binder (commitWithGenBinding), which transfers ownership to the daemon
// copy and retires the store entry immediately, in all apply outcomes.
func (s *Store) bumpCandidatePromotionLocked() {
	s.candidateGen++
}
func (s *Store) bumpCandidateMutationLocked() {
	old := s.candidateGen
	descriptors := s.pendingRenameAncestry[old]
	delete(s.pendingRenameAncestry, old)
	s.candidateGen++
	if len(descriptors) > 0 {
		s.pendingRenameAncestry[s.candidateGen] = descriptors
	}
}

// activeSnapshot is one immutable publication of the active generation +
// compiled config (#9905). Readers load it with a single atomic read and
// therefore observe exactly one publication — never a new token with an old
// pointer or vice versa — which a separately-loaded generation + RLock-read
// pointer cannot guarantee (the pair can straddle a commit).
type activeSnapshot struct {
	gen uint64
	cfg *config.Config
}

// publishActiveLocked publishes the current active generation + compiled
// config. It MUST be called under s.mu.Lock immediately after EVERY
// `s.compiled = …` swap (commit, commit-confirmed, auto-rollback, peer sync,
// load, boot recovery): the structural invariant is that no compiled swap
// lacks a publication, verified by grepping `s\.compiled\s*=` against
// publish call sites. Missing a site would let a cached per-commit
// derivation (daemon zone-id map, #9905) go permanently stale. The
// swap-then-publish order is load-bearing: the snapshot captures the
// just-swapped pointer with a fresh generation, so no publication ever
// pairs an old pointer with a newer generation.
func (s *Store) publishActiveLocked() {
	s.activeSnap.Store(&activeSnapshot{gen: s.activeGen.Add(1), cfg: s.compiled})
}

// publishPreparedActiveLocked publishes a snapshot allocated before a
// provenance gate. The caller holds s.mu, so its prepared generation remains
// the next writer generation until this promotion is published.
func (s *Store) publishPreparedActiveLocked(snapshot *activeSnapshot) {
	s.activeGen.Store(snapshot.gen)
	s.activeSnap.Store(snapshot)
}

// PublishRefreshedDNS swaps the compiled active config to refreshed ONLY
// if base is still the compiled active config, and publishes the new
// generation via publishActiveLocked (#16606). It deliberately does NOT
// touch s.active (the persisted operator tree): DNS answers are runtime
// state (json:"-"), never persisted, and the tree/hash/digest identity of
// the operator config is unchanged. Without this swap the refreshed clone
// the daemon applied to the dataplane is invisible to every reader of
// ActiveConfig — scheduler and route-overlay republishes rebuild
// address-book rows from the stale generation and silently re-ship the
// old answer, and show surfaces render the stale answer too.
//
// Returns false (no swap) when base is no longer active, so a stale tick
// cannot overwrite a newer generation. MUST be called under the caller's
// apply serialization (daemon applySem). Published configs are immutable
// (#16687): this swap is how refreshed DNS answers become visible.
func (s *Store) PublishRefreshedDNS(base, refreshed *config.Config) bool {
	if s == nil || base == nil || refreshed == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.compiled != base {
		return false
	}
	s.compiled = refreshed
	s.publishActiveLocked()
	return true
}

// PublishRefreshedDNSForGeneration swaps the compiled active config to
// refreshed only while the active operator-tree generation still matches
// generation, then publishes the new compiled snapshot. Unlike
// PublishRefreshedDNS's base-pointer CAS, this permits a same-generation DNS
// clone published by another apply to be superseded by a refresh tick that
// already applied later under the daemon's apply serialization. A commit or
// sync that changes the operator tree has a different guarded hash and rejects
// stale refresh. Like PublishRefreshedDNS, this does not modify the persisted
// operator tree and MUST be called under apply serialization.
func (s *Store) PublishRefreshedDNSForGeneration(generation string, refreshed *config.Config) bool {
	if s == nil || generation == "" || refreshed == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil || guardedConfigHash(s.active) != generation {
		return false
	}
	s.compiled = refreshed
	s.publishActiveLocked()
	return true
}

// CandidateGeneration returns the current candidate generation token. Used by
// the daemon's commit transaction (paired with CompileCandidateGen) and by
// tests asserting that mutating ops advance the token.
func (s *Store) CandidateGeneration() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.candidateGen
}

// CandidateTree returns a deep copy of the candidate tree, or nil when not
// in configuration mode (#14981). The copy is the caller's to expand or
// render; the live candidate is never aliased.
func (s *Store) CandidateTree() *config.ConfigTree {
	s.mu.RLock()
	var candidate *config.ConfigTree
	if s.candidate != nil {
		candidate = s.candidate.Clone()
	}
	afterSample := s.afterCandidateGateSampleForTesting
	s.mu.RUnlock()
	if afterSample != nil {
		afterSample()
	}
	return candidate
}

// CandidateGateSample returns a deep copy of the candidate, its generation,
// and a deep copy of the active tree from one store-lock acquisition
// (#17676). The generation binds exactly the trees returned here; callers
// must authorize these snapshots and carry this generation to promotion.
func (s *Store) CandidateGateSample() (candidate *config.ConfigTree, generation uint64, active *config.ConfigTree) {
	s.mu.RLock()
	if s.candidate != nil {
		candidate = s.candidate.Clone()
	}
	if s.active != nil {
		active = s.active.Clone()
	}
	generation = s.candidateGen
	afterSample := s.afterCandidateGateSampleForTesting
	s.mu.RUnlock()
	if afterSample != nil {
		afterSample()
	}
	return candidate, generation, active
}

// ActiveSnapshot returns the published active generation + compiled config
// (#9905): (0, nil) on a fresh store, advanced by every compiled-active
// swap. Lock-free (one atomic load of an immutable pair) — the warm-path
// probe that lets a caller reuse a cached per-commit derivation with zero
// store locks. An unchanged generation means the cached derivation is
// current; any change means rebuild from the returned config (no ActiveConfig
// call needed — the snapshot already carries the exact pointer published at
// that generation). A nil config means "no compiled config", matching
// ActiveConfig-nil semantics (bootstrap reset, failed recovery compile).
func (s *Store) ActiveSnapshot() (uint64, *config.Config) {
	if snap := s.activeSnap.Load(); snap != nil {
		return snap.gen, snap.cfg
	}
	return 0, nil
}

// CompileCandidateGen atomically compiles the current candidate AND reads the
// candidate generation token under a SINGLE read lock, so the returned compiled
// config and generation are a consistent pair describing the same candidate
// state (#5848). The daemon runs its external #1956 device-map hardware
// pre-flight on the returned compiled snapshot OUTSIDE the store lock, then
// commits with the returned generation via CommitWithDescriptionGen /
// CommitConfirmedGen so a concurrent candidate mutation between snapshot and
// promote is a CONFLICT, not a silent substitution.
//
// The generation is returned even when the candidate is absent or fails
// commit-check: the daemon still gen-binds the subsequent commit so that a
// candidate which a concurrent edit turns FROM non-compiling INTO a valid
// (e.g. management-stranding) config cannot be promoted without a fresh
// pre-flight. When compilation fails the returned *config.Config is nil and the
// caller skips the hardware pre-flight (there is nothing to examine); the
// generation-bound commit then recompiles under the lock and surfaces the SAME
// compile/mode error when the candidate is unchanged.
func (s *Store) CompileCandidateGen() (*config.Config, uint64, error) {
	return s.CompileCandidateGenAs(CommitAuthority{})
}

// CompileCandidateGenAs is CompileCandidateGen for the committer that will
// promote the candidate, so a pre-flight sees the same #18744 placeholder
// decision as the commit. The bootstrap import passes its own authority, so
// its device-map pre-flight is not skipped by a refusal its commit would not
// make.
func (s *Store) CompileCandidateGenAs(authority CommitAuthority) (*config.Config, uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	gen := s.candidateGen
	if s.candidate == nil {
		return nil, gen, fmt.Errorf("not in configuration mode")
	}
	compiled, err := s.compileTreeAsWithPackedTailGate18771(s.candidate, authority.isBootstrapImport(), false)
	if err != nil {
		return nil, gen, err
	}
	return compiled, gen, nil
}

// CandidateConfigForCompletion returns the config reference-value
// completion should draw from in config mode (#15272 B24-04): a strict
// candidate compile cached by candidate generation, so names created or
// deleted in the candidate are offered/suppressed before commit. It
// returns (nil, false) when not in config mode or the candidate does not
// compile (fail closed: callers fall back to the active config, whose
// names commit-time validation still backstops). The cached compile is
// invalidated by any candidateGen bump. Compile runs under the read
// lock, matching CompileCandidateGen.
func (s *Store) CandidateConfigForCompletion() (*config.Config, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.candidate == nil || !s.configDir {
		return nil, false
	}
	return s.candidateConfigForCompletionLocked()
}

// CandidateConfigForCompletionAs returns the compiled candidate config and
// whether the predefined catalogue stays suppressed (!everCommitted, #5763)
// for sessionID under a single read lock (#19500).
//
// It returns (nil, false, false) — without acquiring completionMu or compiling
// s.candidate — whenever:
//   - configuration mode is inactive or candidate is nil;
//   - a named session holds the lock and differs from sessionID (including
//     empty sessionID);
//   - the lock is ownerless (holder == "") and either !allowOwnerless or
//     sessionID was previously reclaimed (#9632/#14990);
//   - the candidate fails to compile.
//
// Checking holder ownership, compiling/reading the generation cache, and
// reading everCommitted under the same RLock eliminates both cross-session
// candidate disclosure (including TOCTOU handoffs) and RLock compile
// contention from non-owning or PermView callers.
func (s *Store) CandidateConfigForCompletionAs(sessionID string, allowOwnerless bool) (*config.Config, bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.candidate == nil || !s.configDir {
		return nil, false, false
	}
	holder := s.effectiveHolderLocked()
	if holder != "" {
		if sessionID == "" || holder != sessionID {
			return nil, false, false
		}
	} else {
		if !allowOwnerless {
			return nil, false, false
		}
		if sessionID != "" {
			if _, reclaimed := s.reclaimedHolders[sessionID]; reclaimed {
				return nil, false, false
			}
		}
	}
	compiled, ok := s.candidateConfigForCompletionLocked()
	if !ok {
		return nil, false, false
	}
	return compiled, !s.everCommitted, true
}

func (s *Store) candidateConfigForCompletionLocked() (*config.Config, bool) {
	gen := s.candidateGen
	s.completionMu.Lock()
	if s.completionCacheGen == gen && s.completionCacheOK {
		cached := s.completionCache
		s.completionMu.Unlock()
		return cached, true
	}
	if s.completionCacheGen == gen && !s.completionCacheOK {
		s.completionMu.Unlock()
		return nil, false
	}
	s.completionMu.Unlock()
	compiled, err := s.compileTree(s.candidate)
	s.completionMu.Lock()
	s.completionCache, s.completionCacheGen, s.completionCacheOK = compiled, gen, err == nil
	s.completionMu.Unlock()
	if err != nil {
		return nil, false
	}
	return compiled, true
}
