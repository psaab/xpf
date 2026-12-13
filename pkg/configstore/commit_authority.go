package configstore

import (
	"errors"
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// ErrCommitAuthorityMissing is returned by the authority-bound commit entry
// points when the caller passes a ZERO CommitAuthority (#6808).
//
// It exists so the zero value fails CLOSED. The obvious design — let the zero
// value mean "internal committer, skip the holder check" — would put the
// god-mode capability at the exact value a forgotten struct field, a
// zero-initialised slot, or a `CommitAuthority{}` written by someone who did
// not know better already produces. The explicit parameter would then catch
// OMISSION (it would not compile) while silently admitting a
// wrong-but-compiling zero, which reads as deliberate in review. Internal
// committers must say so with InternalCommitter().
var ErrCommitAuthorityMissing = errors.New(
	"commit authority missing: the caller did not state whose authority this commit runs under " +
		"(use configstore.InternalCommitter() for a system/daemon commit, or AuthorizeCommit for a session)")

// ErrConfigHolderTurnover is returned when a commit that was authorized for one
// config-lock holder reaches promotion after the lock has turned over — the
// holder released it (explicitly, by disconnect, or by idle-lease reclaim) and
// possibly another session acquired it and staged different work (#6808).
//
// It is a distinct sentinel from ErrCandidateGenerationConflict because the
// correct reaction is the OPPOSITE. A generation conflict means "the content
// moved, re-examine and retry" — commitWithGenBinding retries it deliberately.
// A holder turnover means "the authority that permitted this commit is gone";
// retrying would re-snapshot and promote the NEW holder's candidate under the
// OLD holder's authorization, which is the substitution this closes. So this
// sentinel must never be fed to that retry loop.
var ErrConfigHolderTurnover = errors.New(
	"config lock changed hands during commit preparation; the commit was not applied " +
		"(re-enter configuration mode and commit again)")

// ErrCommitCandidateChanged is returned when a commit whose expanded
// candidate was priced by the #14981 gate at the transport interceptor
// reaches promotion against a different candidate generation (#16611).
// It is deliberately NOT ErrCandidateGenerationConflict: that sentinel
// feeds commitWithGenBinding's adopt-on-conflict retry, which would
// re-snapshot and promote the changed candidate without re-pricing it
// for the committing class. A gate-bound commit whose candidate moved
// must be refused outright; the operator re-issues the commit, the
// interceptor prices the new candidate, and only that priced tree may
// be promoted.
var ErrCommitCandidateChanged = errors.New(
	"candidate configuration changed after the commit authorization gate priced it; " +
		"the commit was not applied (re-issue the commit so the new candidate is adjudicated)")

// ErrCommitConfirmedRolledBack is returned when a commit reaches
// promotion after a commit-confirmed timeout rollback discarded the
// dirty candidate the commit was authorized to promote (#16719).
//
// It is deliberately NOT ErrConfigHolderTurnover and NOT
// ErrCandidateGenerationConflict. A generation conflict means
// "re-examine and retry" — commitWithGenBinding retries it, which
// would re-snapshot the rollback-reset candidate and promote it,
// reporting success for a candidate the operator never staged. A
// holder turnover means the lock changed hands. Neither is true
// here: the same holder still holds the lock, but the staged edits
// it authorized were rolled back and discarded. Retrying silently
// would promote the rollback target; the operator must re-stage the
// edits and commit again. The daemon's generation-retry loop must
// therefore never see this wrapped as either of those sentinels.
var ErrCommitConfirmedRolledBack = errors.New(
	"commit-confirmed window rolled back; staged edits were discarded — " +
		"the commit was not applied (re-stage your edits and commit again)")

// commitAuthorityKind distinguishes the three states a CommitAuthority can be
// in. The zero value is deliberately the INVALID one — see
// ErrCommitAuthorityMissing.
type commitAuthorityKind uint8

const (
	// authorityUnset is the zero value: no authority was stated. Rejected.
	authorityUnset commitAuthorityKind = iota
	// authorityInternal is a system/daemon committer that legitimately carries
	// no config-lock session (HA sync, event engine, in-process CLI, tests).
	// It carries no mint-time lock state and is accepted unconditionally —
	// see #15208 for why only directly-constructed authorities are this
	// kind.
	authorityInternal
	// authorityInternalEpochBound is an internal authority MINTED by the
	// store (AuthorizeCommitAs with sessionID == "") while nobody held
	// the config lock (#15208, A19-02). It stays internal — IsInternal,
	// SessionID and the journal principal behave exactly as
	// authorityInternal — but it is bound to the holder epoch observed at
	// mint time: any later lock acquisition (or release) means the
	// candidate at promotion belongs to a holder the mint never saw, and
	// promoting it would apply that holder's work under the minting
	// caller's journal principal.
	authorityInternalEpochBound
	// authorityHolder is a transport session that passed the holder gate, bound
	// to the holder identity AND the epoch observed at that moment.
	authorityHolder
	// authoritySystemHolder is an autonomous internal subsystem (such as the
	// event engine) holding a reserved exclusive config lock (#19262). Like
	// authorityHolder, it is bound to the exact holder identity, holder epoch,
	// rollback-discard generation, and staged candidate generation so a lock
	// turnover (clear system config-lock) or intervening candidate edit refuses
	// promotion instead of committing foreign edits under the system principal.
	// Unlike authorityHolder, IsInternal() remains true so autonomous-commit
	// bookkeeping (such as advisory baseline invalidation) stays intact.
	authoritySystemHolder
)

// CommitAuthority states whose authority a commit transaction runs under, and
// is verified again at promotion under the store lock (#6808).
//
// The defect it closes: the REST and gRPC commit paths verified the config-lock
// holder, then invoked a daemon callback carrying NO identity. Between the two,
// the lock could turn over — the holder exits, disconnects, or is reclaimed on
// its idle lease, and another session enters and stages different edits — and
// the in-flight commit would snapshot and promote the NEW holder's candidate
// under the ORIGINAL holder's authorization.
//
// The #5848 candidate-generation binding does not close it. That binding proves
// the candidate CONTENT did not move between the daemon's snapshot and the
// promotion; it says nothing about WHO holds the lock, takes no session id, and
// a turnover completing BEFORE the snapshot (i.e. while the commit waits on the
// apply semaphore, which is where a busy daemon actually waits) yields a
// perfectly consistent generation pair describing the new holder's candidate.
//
// It is passed as an explicit parameter rather than carried on a Context so a
// caller cannot omit it: an absent context value is indistinguishable from a
// deliberate one and would degrade silently to a bypass on an authorization
// path.
type CommitAuthority struct {
	kind      commitAuthorityKind
	sessionID string
	// journalPrincipal is a redacted, transport-derived actor label. It is
	// deliberately separate from sessionID: the latter is a bearer-like
	// lock token and must never be written to the audit journal verbatim.
	journalPrincipal string
	// epoch is the holder epoch observed when this authority was minted. It
	// distinguishes "the same session still holds the lock" from "the lock was
	// released and re-acquired", which the session id alone cannot: the same
	// session can legitimately re-enter, and a wall-clock stamp cannot tell
	// a held lock from a re-taken one.
	epoch uint64
	// discardGen is the store's rollbackDiscardGen observed when this
	// authority was minted (#16719). A commit-confirmed rollback that
	// discarded a dirty candidate advances that counter, so a mint
	// recorded before the discard differs from the current value and
	// verifyCommitAuthorityLocked refuses it. Only store-minted
	// authorities (AuthorizeCommitAs) record it; directly-constructed
	// InternalCommitter authorities leave it zero and are fenced by
	// the daemon's PromotionStale check instead.
	discardGen uint64
	// candidateGenBound pins this authority to one exact staged candidate
	// generation (#19262). Unlike gateBound (which re-prices a moved candidate
	// for an operator login class), a pinned autonomous authority refuses
	// promotion outright with ErrCommitCandidateChanged if ANY mutation moved
	// the candidate after the batch finished staging and CommitCheck — even an
	// internal "" edit that bypassed ensureHolderLocked.
	candidateGenBound  bool
	pinnedCandidateGen uint64
	// gateBound records that the transport interceptor priced the
	// candidate's group-expanded paths for gateClass (#16611) against
	// gateCandidateGen / gateActive. verifyCommitAuthorityLocked refuses
	// promotion when the candidate generation moved — the promoted tree
	// would be one the gate never adjudicated. cfg/class/active are the
	// priced snapshot; they are consulted only when gateBound is set.
	gateBound        bool
	gateClass        string
	gateCandidateGen uint64
	gateActive       *config.ConfigTree
	gateCfg          *config.Config
	// ifMatchActive carries optional RFC 9110 If-Match header values checked
	// against the active configuration ETag at authorization AND atomically
	// re-verified under Store.mu at commit promotion (#19589).
	ifMatchActive []string
}

// InternalCommitter returns an explicitly unattributed authority for a
// system/daemon commit that legitimately carries no config-lock session. The
// action-specific autonomous paths use InternalCommitterAs so they can name
// their known system source; direct/legacy callers remain "unknown".
func InternalCommitter() CommitAuthority {
	return InternalCommitterAs(UnknownPrincipal)
}

// InternalCommitterAs returns an internal authority with an explicit,
// non-secret journal actor/source label.
func InternalCommitterAs(principal string) CommitAuthority {
	return CommitAuthority{kind: authorityInternal, journalPrincipal: principal}
}

// BootstrapPrincipal names the daemon's first-boot import of the text config
// (daemon.bootstrapFromFile). The #18744 placeholder gate does not judge that
// import on a store that has never committed (placeholderJudgedLocked).
const BootstrapPrincipal = "system:bootstrap"

// isBootstrapImport reports whether a is the bootstrap import's authority: an
// internal authority named BootstrapPrincipal. A session authority, or a
// principal string passed to CommitWithDescriptionAs, never qualifies. Any
// internal caller can mint one, so the name is reserved for
// daemon.bootstrapFromFile by convention, not enforced by type.
func (a CommitAuthority) isBootstrapImport() bool {
	return a.kind == authorityInternal && a.journalPrincipal == BootstrapPrincipal
}

// IsInternal reports whether a is the system/daemon authority. Exported for the
// daemon's logging and for tests asserting which authority a path used. An
// epoch-bound internal authority (#15208) and a holder-bound system authority
// (#19262) are still internal: they represent autonomous system committers
// rather than operator transport sessions.
func (a CommitAuthority) IsInternal() bool {
	return a.kind == authorityInternal || a.kind == authorityInternalEpochBound || a.kind == authoritySystemHolder
}

// SessionID returns the config session this authority is bound to, or "" for an
// internal or unset authority.
func (a CommitAuthority) SessionID() string { return a.sessionID }

// JournalPrincipal returns the redacted principal to stamp on journal entries
// produced by this commit. Missing values stay explicitly unknown.
func (a CommitAuthority) JournalPrincipal() string {
	if strings.TrimSpace(a.journalPrincipal) == "" {
		return UnknownPrincipal
	}
	return a.journalPrincipal
}

// verifyCommitAuthorityLocked re-checks at promotion time that the authority a
// commit was granted still holds. Caller holds s.mu — the check and the
// promotion it guards MUST be atomic, or the turnover simply moves into the gap
// between them.
func (s *Store) verifyCommitAuthorityLocked(a CommitAuthority) error {
	if err := s.verifyRollbackDiscardLocked(a); err != nil {
		return err
	}
	switch a.kind {
	case authorityInternal:
		return nil
	case authorityInternalEpochBound:
		// #15208 (A19-02): this authority was minted while nobody held
		// the lock, so it authorized "whatever candidate exists, owned
		// by nobody". A lock turnover since then — above all a holder
		// ACQUIRING the lock and staging work — means the candidate now
		// belongs to someone the mint never authorized. Refuse with
		// the turnover sentinel (never a generation conflict, or the
		// daemon's retry would automate the substitution). No turnover
		// means the same unheld state the mint observed: proceed.
		if s.holderEpoch != a.epoch {
			return fmt.Errorf("%w (internal authority minted unheld at holder epoch %d; now %q at epoch %d)",
				ErrConfigHolderTurnover, a.epoch, s.effectiveHolderLocked(), s.holderEpoch)
		}
		return s.verifyGateBindingLocked(a)
	case authorityHolder, authoritySystemHolder:
		holder := s.effectiveHolderLocked()
		if holder != a.sessionID || s.holderEpoch != a.epoch {
			return fmt.Errorf("%w (authorized for session %q at holder epoch %d; now %q at epoch %d)",
				ErrConfigHolderTurnover, a.sessionID, a.epoch, holder, s.holderEpoch)
		}
		if a.candidateGenBound {
			// #19262: check cluster read-only BEFORE the pinned candidateGen
			// mismatch so an RG0 demotion + SyncApplyGated reset while parked
			// on applySem surfaces ErrClusterReadOnly (preserving #10874 HA
			// deferral) instead of ErrCommitCandidateChanged.
			if err := s.ensureWritableLocked(); err != nil {
				return err
			}
			if s.candidateGen != a.pinnedCandidateGen {
				return fmt.Errorf("%w (pinned generation %d, current %d)",
					ErrCommitCandidateChanged, a.pinnedCandidateGen, s.candidateGen)
			}
		}
		if err := s.verifyGateBindingLocked(a); err != nil {
			return err
		}
		return s.checkActiveIfMatchLocked(a.ifMatchActive)
	default:
		return ErrCommitAuthorityMissing
	}
}

// verifyRollbackDiscardLocked refuses a store-minted authority that
// predates a commit-confirmed rollback which discarded the dirty
// candidate that authority was minted to promote (#16719). It runs
// BEFORE the holder/epoch identity check so the operator sees the
// true cause — the window rolled back and the staged edits are gone
// — rather than a misleading holder-turnover refusal. Epoch-bound
// authorities (holder and unheld-internal) carry the discard
// generation recorded at mint time; directly-constructed
// authorityInternal carries none and is covered by the daemon's
// PromotionStale fence in commitWithGenBinding.
//
// The check is an inequality on the dedicated rollbackDiscardGen
// counter, not a comparison on holderEpoch: in the #16719 shape the
// holder never turns over, so a pre-discard mint and a post-discard
// mint by the same holder share a holderEpoch and no ordering on
// that counter separates them (a strict < misses the stale mint; a
// <= wedges every later commit by that holder). The dedicated
// counter separates them exactly — a fresh mint after the discard
// records the new value and promotes normally.
func (s *Store) verifyRollbackDiscardLocked(a CommitAuthority) error {
	switch a.kind {
	case authorityHolder, authorityInternalEpochBound, authoritySystemHolder:
		if a.discardGen != s.rollbackDiscardGen {
			return fmt.Errorf("%w (authority minted at rollback-discard generation %d, current %d)",
				ErrCommitConfirmedRolledBack, a.discardGen, s.rollbackDiscardGen)
		}
	}
	return nil
}

// RollbackDiscardGen returns the current rollback-discard generation
// (#16719): a monotonic counter advanced on every commit-confirmed
// rollback that discarded a dirty candidate. The daemon samples it
// before waiting on applySem and re-checks it via PromotionStale
// before binding a candidate generation.
func (s *Store) RollbackDiscardGen() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rollbackDiscardGen
}

// PromotionStale reports whether a daemon commit transaction that
// sampled discardGen (via RollbackDiscardGen) before acquiring
// applySem is now stale because a dirty-discarding rollback won the
// semaphore in between (#16719). The caller holds applySem; the
// re-check and the subsequent promotion are serialized by it, so a
// true result means the candidate the commit examined no longer
// exists and promoting the reset candidate would report success for
// edits that were discarded. Equal values proceed — including the
// common no-discard case where both are the same counter value.
func (s *Store) PromotionStale(discardGen uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rollbackDiscardGen != discardGen
}

// verifyGateBindingLocked re-adjudicates a gate-bound commit at
// promotion (#16611). When the candidate generation is unchanged the
// priced tree is exactly the tree being promoted, so no work is
// needed. When it moved, the candidate is expanded and priced again
// for the committing class against the priced active snapshot: a
// same-holder copy/rename that landed between the interceptor gate
// and promotion is refused here, under the store lock, even though
// the daemon's generation-bound promote loop re-snapshotted it. An
// expansion or class error fails closed.
func (s *Store) verifyGateBindingLocked(a CommitAuthority) error {
	if !a.gateBound {
		return nil
	}
	if s.candidateGen == a.gateCandidateGen {
		return nil
	}
	if s.candidate == nil {
		return fmt.Errorf("%w (priced generation %d, candidate gone)",
			ErrCommitCandidateChanged, a.gateCandidateGen)
	}
	candidate := s.candidate.Clone()
	if err := config.AuthorizeExpandedCandidate(a.gateCfg, a.gateClass, candidate, a.gateActive); err != nil {
		return err
	}
	return fmt.Errorf("%w (priced generation %d, current %d)",
		ErrCommitCandidateChanged, a.gateCandidateGen, s.candidateGen)
}

// AuthorizeCommit verifies that sessionID may commit and mints the authority to
// be re-verified at promotion, both under a SINGLE acquisition of s.mu (#6808).
//
// Doing the check and the mint under one lock acquisition is the point: two
// calls would leave a window in which the lock turns over between "you are the
// holder" and "here is the epoch you hold it at", which is the same defect one
// level down.
//
// It is the authority-bearing replacement for EnsureConfigHolder on the
// commit-family paths. sessionID == "" yields InternalCommitter(), matching the
// documented internal/system bypass in ensureHolderLocked.
func (s *Store) AuthorizeCommit(sessionID string) (CommitAuthority, error) {
	return s.AuthorizeCommitAs(sessionID, UnknownPrincipal)
}

// AuthorizeCommitAs is AuthorizeCommit with the already-authorized transport
// principal attached for audit attribution. The principal is supplied by the
// REST/gRPC handler that already resolved it; this method never trusts a
// caller-controlled identity for authorization.
//
// #14990: a non-empty sessionID that does not hold the lock must never be
// minted an internal authority. Previously a named session that passed
// ensureHolderLocked only via the !configDir / empty-holder bypasses
// received InternalCommitterAs — an unexpiring authority that
// verifyCommitAuthorityLocked accepts unconditionally — so a non-holder or
// evicted session could promote another operator's candidate at any later
// time. Only sessionID == "" (the explicit internal/system caller) may
// receive internal authority; a named session must be the recorded holder
// and receives a holder-bound (epoch-bound) authority, otherwise it is
// refused with ErrConfigLockedByOther. ensureHolderLocked already refuses
// reclaimed holders on an unowned lock, so that refusal is preserved here.
//
// #15208 (A19-02): the sessionID == "" mint reached while the lock is
// UNHELD (!configDir, or an unowned internal candidate) is bound to the
// holder epoch observed here. Such a mint authorized a candidate owned
// by nobody; if a holder acquires the lock before promotion, the
// candidate belongs to that holder and this authority must not promote
// it — verifyCommitAuthorityLocked refuses with
// ErrConfigHolderTurnover. A mint reached while a lock IS held (only
// reachable via an unowned internal candidate being edited under the
// #5059 pass, where the internal caller deliberately promotes the
// shared candidate) stays unconditional authorityInternal, as do the
// directly-constructed InternalCommitter()/InternalCommitterAs
// authorities, which carry no mint-time lock state.
func (s *Store) AuthorizeCommitAs(sessionID, principal string) (CommitAuthority, error) {
	return s.AuthorizeCommitAsIfMatch(sessionID, principal, nil)
}

// AuthorizeCommitAsIfMatch is AuthorizeCommitAs with an optional RFC 9110
// If-Match precondition evaluated atomically under the store write lock AFTER
// holder ownership is verified (so a non-holder gets ErrConfigLockedByOther
// without disclosing the live ETag) and re-verified at promotion time (#19589).
func (s *Store) AuthorizeCommitAsIfMatch(sessionID, principal string, ifMatch []string) (CommitAuthority, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureHolderLocked(sessionID); err != nil {
		return CommitAuthority{}, err
	}
	if sessionID == "" {
		if err := s.checkActiveIfMatchLocked(ifMatch); err != nil {
			return CommitAuthority{}, err
		}
		cloned := append([]string(nil), ifMatch...)
		if !s.configDir || s.effectiveHolderLocked() == "" {
			return CommitAuthority{
				kind:             authorityInternalEpochBound,
				journalPrincipal: principal,
				epoch:            s.holderEpoch,
				discardGen:       s.rollbackDiscardGen,
				ifMatchActive:    cloned,
			}, nil
		}
		auth := InternalCommitterAs(principal)
		auth.ifMatchActive = cloned
		return auth, nil
	}
	if !s.configDir || s.effectiveHolderLocked() != sessionID {
		return CommitAuthority{}, fmt.Errorf("%w", ErrConfigLockedByOther)
	}
	if err := s.checkActiveIfMatchLocked(ifMatch); err != nil {
		return CommitAuthority{}, err
	}
	return CommitAuthority{
		kind:             authorityHolder,
		sessionID:        sessionID,
		journalPrincipal: principal,
		epoch:            s.holderEpoch,
		discardGen:       s.rollbackDiscardGen,
		ifMatchActive:    append([]string(nil), ifMatch...),
	}, nil
}

// AuthorizeSystemCommitAs verifies that holder currently owns an exclusive
// reserved system config lock (prefix ReservedSystemHolderPrefix) and mints a
// holder-bound, epoch-bound, candidate-generation-pinned CommitAuthority
// together with the exact candidateGen observed under the same store lock
// acquisition (#19262).
//
// Because the minted authority pins holder, holderEpoch, rollbackDiscardGen,
// and candidateGen, promotion refuses with ErrConfigHolderTurnover if the lock
// was cleared/taken over (for example via clear system config-lock while
// waiting on applySem) and refuses with ErrCommitCandidateChanged if ANY edit
// mutated the candidate after staging. Neither sentinel feeds the daemon's
// commitWithGenBinding retry loop, so foreign edits can never be adopted and
// promoted under principal.
func (s *Store) AuthorizeSystemCommitAs(holder, principal string) (CommitAuthority, uint64, error) {
	if !strings.HasPrefix(holder, ReservedSystemHolderPrefix) ||
		strings.TrimSpace(strings.TrimPrefix(holder, ReservedSystemHolderPrefix)) == "" {
		return CommitAuthority{}, 0, fmt.Errorf("%w: system commit authority requires a reserved system holder", ErrConfigLockedByOther)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureWritableLocked(); err != nil {
		return CommitAuthority{}, 0, err
	}
	if err := s.ensureHolderLocked(holder); err != nil {
		return CommitAuthority{}, 0, err
	}
	if !s.configDir || s.exclusiveHolder != holder || s.candidate == nil {
		return CommitAuthority{}, 0, fmt.Errorf("%w", ErrConfigLockedByOther)
	}
	return CommitAuthority{
		kind:               authoritySystemHolder,
		sessionID:          holder,
		journalPrincipal:   principal,
		epoch:              s.holderEpoch,
		discardGen:         s.rollbackDiscardGen,
		candidateGenBound:  true,
		pinnedCandidateGen: s.candidateGen,
	}, s.candidateGen, nil
}

// WithCommitGate binds this authority to the candidate the transport
// interceptor priced for class at gateCandidateGen (#16611). The cfg
// and active arguments are the priced snapshots the interceptor
// adjudicated against; they are retained so promotion can re-price a
// changed candidate for the same class under the store lock. A zero
// class leaves the authority unbound (unrestricted classes are
// unaffected). Calling it on an internal authority is a no-op: system
// committers carry no login class to price.
func (a CommitAuthority) WithCommitGate(cfg *config.Config, class string, candidateGen uint64, active *config.ConfigTree) CommitAuthority {
	if class == "" || a.kind == authorityInternal || a.kind == authoritySystemHolder || a.kind == authorityUnset {
		return a
	}
	a.gateBound = true
	a.gateClass = class
	a.gateCandidateGen = candidateGen
	// Deep-copy cfg: the caller may retain and mutate the admitted
	// snapshot (a test fixture, a re-resolved active config), and the
	// priced verdict must be recomputed against the rules as priced.
	if cfg != nil {
		clone := *cfg
		if cfg.System.Login != nil {
			login := *cfg.System.Login
			login.Classes = make([]*config.LoginClass, len(cfg.System.Login.Classes))
			for i, lc := range cfg.System.Login.Classes {
				if lc == nil {
					continue
				}
				lcClone := *lc
				login.Classes[i] = &lcClone
			}
			clone.System.Login = &login
		}
		a.gateCfg = &clone
	}
	if active != nil {
		a.gateActive = active.Clone()
	}
	return a
}

// GateBound reports whether this authority carries a #16611 priced-gate
// binding. Exported for tests asserting which commits are bound.
func (a CommitAuthority) GateBound() bool { return a.gateBound }

// HolderEpoch returns the current holder epoch. Exported for tests asserting
// that acquisition and release advance it.
func (s *Store) HolderEpoch() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.holderEpoch
}
