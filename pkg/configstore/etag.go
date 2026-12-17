package configstore

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/config"
)

// etagHMACKey is a per-process 256-bit random HMAC key used to derive strong
// configuration ETags. Keying the digest with an unpredictable process secret
// eliminates offline secret-guessing / dictionary-oracle attacks against
// config ETags while preserving deterministic strong comparison within the
// running daemon and sensitivity to edits in every leaf (including secrets).
var etagHMACKey = newETagHMACKey()

func newETagHMACKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("configstore: failed to generate ETag HMAC key: %v", err))
	}
	return key
}

// ErrPreconditionFailed is returned when a caller supplies an RFC 9110
// If-Match header that does not strongly match the current configuration ETag.
var ErrPreconditionFailed = errors.New("precondition failed")

// PreconditionFailedError carries the caller's If-Match header value and the
// live strong ETag observed atomically under the store write lock.
type PreconditionFailedError struct {
	Expected string
	Current  string
}

func (e *PreconditionFailedError) Error() string {
	return fmt.Sprintf("%s: configuration ETag is %s, If-Match was %s", ErrPreconditionFailed, e.Current, e.Expected)
}

func (e *PreconditionFailedError) Unwrap() error { return ErrPreconditionFailed }

// ConfigTreeETag computes a deterministic strong RFC 9110 entity-tag for tree
// using the process HMAC-SHA256 key.
func ConfigTreeETag(tree *config.ConfigTree) string {
	return ConfigTreeETagVariant(tree, "")
}

// ConfigTreeETagVariant computes a representation-scoped strong RFC 9110
// entity-tag for tree and representation selector variant (for example format
// and path on /api/v1/config/show or /api/v1/config/export).
func ConfigTreeETagVariant(tree *config.ConfigTree, variant string) string {
	var canonical string
	if tree != nil {
		canonical = tree.Format()
	}
	mac := hmac.New(sha256.New, etagHMACKey)
	mac.Write([]byte("xpf-config-etag-v1\x00"))
	mac.Write([]byte(variant))
	mac.Write([]byte{0})
	mac.Write([]byte(canonical))
	return `"` + hex.EncodeToString(mac.Sum(nil)) + `"`
}

// ConfigTreeETagDiff computes a strong RFC 9110 entity-tag covering both the
// baseline and target configuration trees rendered by a diff response.
func ConfigTreeETagDiff(base, target *config.ConfigTree) string {
	var baseCanonical, targetCanonical string
	if base != nil {
		baseCanonical = base.Format()
	}
	if target != nil {
		targetCanonical = target.Format()
	}
	mac := hmac.New(sha256.New, etagHMACKey)
	mac.Write([]byte("xpf-config-diff-etag-v1\x00"))
	mac.Write([]byte(baseCanonical))
	mac.Write([]byte{0})
	mac.Write([]byte(targetCanonical))
	return `"` + hex.EncodeToString(mac.Sum(nil)) + `"`
}

// MatchETagHeaderValues evaluates all RFC 9110 If-Match / If-None-Match header
// values against currentETag using quote-aware entity-tag scanning.
//
// When values is empty, present is false and matched is false. When one or
// more header lines are present (even if a line is blank), present is true and
// every header line is scanned so an empty leading header cannot bypass a
// subsequent If-Match / If-None-Match header. strongOnly=true enforces strong
// comparison (rejecting weak W/"..." entity-tags) per RFC 9110 §8.8.3.2.
func MatchETagHeaderValues(values []string, currentETag string, strongOnly bool) (present bool, matched bool, raw string) {
	if len(values) == 0 {
		return false, false, ""
	}
	present = true
	trimmed := make([]string, 0, len(values))
	for _, v := range values {
		t := strings.TrimSpace(v)
		if t != "" {
			trimmed = append(trimmed, t)
		}
		if etagHeaderLineMatches(t, currentETag, strongOnly) {
			matched = true
		}
	}
	raw = strings.Join(trimmed, ", ")
	return present, matched, raw
}

func etagHeaderLineMatches(line, currentETag string, strongOnly bool) bool {
	if line == "" || currentETag == "" {
		return false
	}
	i := 0
	n := len(line)
	for i < n {
		// Skip OWS and list separator commas.
		for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
			i++
		}
		if i >= n {
			break
		}
		// Wildcard `*`.
		if line[i] == '*' {
			j := i + 1
			for j < n && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j == n || line[j] == ',' {
				return true
			}
			// Malformed token starting with '*'; advance past next comma.
			for i < n && line[i] != ',' {
				i++
			}
			continue
		}
		// Optional weak indicator `W/` (case-sensitive per RFC 9110 §8.8.3).
		weak := false
		if i+2 < n && line[i] == 'W' && line[i+1] == '/' && line[i+2] == '"' {
			weak = true
			i += 2
		}
		if i >= n || line[i] != '"' {
			// Malformed token; skip until next comma.
			for i < n && line[i] != ',' {
				i++
			}
			continue
		}
		start := i
		i++ // consume opening '"'
		for i < n && line[i] != '"' {
			i++
		}
		if i >= n {
			// Unterminated quoted entity-tag.
			break
		}
		i++ // consume closing '"'
		tag := line[start:i]
		// Ensure only OWS precedes comma or end-of-line.
		j := i
		for j < n && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j < n && line[j] != ',' {
			// Trailing garbage after closing quote; reject token.
			for i < n && line[i] != ',' {
				i++
			}
			continue
		}
		i = j
		if weak && strongOnly {
			continue
		}
		if tag == currentETag {
			return true
		}
	}
	return false
}

var activeETagComputeCount atomic.Int64

func (s *Store) activeETagLocked() string {
	activeETagComputeCount.Add(1)
	return ConfigTreeETag(s.active)
}

var candidateETagComputeCount atomic.Int64

func (s *Store) candidateETagLocked() string {
	candidateETagComputeCount.Add(1)
	if s.candidate != nil {
		return ConfigTreeETag(s.candidate)
	}
	return ConfigTreeETag(s.active)
}

func (s *Store) checkActiveIfMatchLocked(ifMatch []string) error {
	if len(ifMatch) == 0 {
		return nil
	}
	cur := s.activeETagLocked()
	present, matched, raw := MatchETagHeaderValues(ifMatch, cur, true)
	if present && !matched {
		return &PreconditionFailedError{Expected: raw, Current: cur}
	}
	return nil
}

func (s *Store) checkCandidateIfMatchLocked(ifMatch []string) error {
	if len(ifMatch) == 0 {
		return nil
	}
	cur := s.candidateETagLocked()
	present, matched, raw := MatchETagHeaderValues(ifMatch, cur, true)
	if present && !matched {
		return &PreconditionFailedError{Expected: raw, Current: cur}
	}
	return nil
}

// ActiveETag returns the strong ETag for the active configuration tree.
func (s *Store) ActiveETag() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeETagLocked()
}

// ActiveConfigAndETag atomically captures the compiled active configuration
// and the strong ETag derived from its active AST tree under one read lock
// (#19603), so a concurrent commit or rollback cannot pair generation A's ETag
// with generation B's compiled body.
func (s *Store) ActiveConfigAndETag() (*config.Config, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.compiled, s.activeETagLocked()
}

// CandidateETag returns the strong ETag for the candidate configuration tree,
// falling back to the active tree when not in configuration mode.
func (s *Store) CandidateETag() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.candidateETagLocked()
}

// SetFromInputAsPlantClassIfMatch atomically verifies session ownership and
// any RFC 9110 If-Match preconditions under the store write lock before
// applying the set edit, returning the post-mutation candidate ETag.
func (s *Store) SetFromInputAsPlantClassIfMatch(sessionID, plantClass, input string, ifMatch []string) (string, error) {
	_, path, quoted, grouped, closed, err := config.ParseSetVerbGroupedClosed("set " + input)
	if err != nil {
		return "", err
	}
	return s.setAsQuotedGroupedPlantClassIfMatch(sessionID, plantClass, path, quoted, grouped, ifMatch, true, closed)
}

// DeleteFromInputAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions under the store write lock before applying the delete
// edit, returning the post-mutation candidate ETag.
func (s *Store) DeleteFromInputAsPlantClassIfMatch(sessionID, plantClass, input string, ifMatch []string) (string, error) {
	_, path, _, grouped, err := config.ParseSetVerbGrouped("delete " + input)
	if err != nil {
		return "", err
	}
	return s.deleteAsGroupedPlantClassIfMatch(sessionID, plantClass, path, grouped, ifMatch, true)
}

// DeactivateFromInputAsPlantClassIfMatch atomically verifies session ownership
// and If-Match preconditions before deactivating a candidate node.
func (s *Store) DeactivateFromInputAsPlantClassIfMatch(sessionID, plantClass, input string, ifMatch []string) (string, error) {
	return s.deactivateFromInputAsPlantClassIfMatch(sessionID, plantClass, input, ifMatch, true)
}

// ActivateFromInputAsPlantClassIfMatch atomically verifies session ownership
// and If-Match preconditions before activating a candidate node.
func (s *Store) ActivateFromInputAsPlantClassIfMatch(sessionID, plantClass, input string, ifMatch []string) (string, error) {
	return s.activateFromInputAsPlantClassIfMatch(sessionID, plantClass, input, ifMatch, true)
}

// AnnotateAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions before annotating a candidate node.
func (s *Store) AnnotateAsPlantClassIfMatch(sessionID, plantClass string, path []string, comment string, ifMatch []string) (string, error) {
	return s.annotateAsPlantClassIfMatch(sessionID, plantClass, path, comment, ifMatch, true)
}

// LoadOverrideAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions before replacing the candidate configuration.
func (s *Store) LoadOverrideAsPlantClassIfMatch(sessionID, plantClass, content string, ifMatch []string) (string, error) {
	return s.loadOverrideAsPlantClassIfMatch(sessionID, plantClass, content, ifMatch, true)
}

// LoadMergeAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions before merging content into the candidate tree.
func (s *Store) LoadMergeAsPlantClassIfMatch(sessionID, plantClass, content string, ifMatch []string) (string, error) {
	return s.loadMergeAsPlantClassIfMatch(sessionID, plantClass, content, ifMatch, true)
}

// LoadSetAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions before replaying flat set/delete commands.
func (s *Store) LoadSetAsPlantClassIfMatch(sessionID, plantClass, content string, ifMatch []string) (int, string, error) {
	return s.loadSetAsPlantClassIfMatch(sessionID, plantClass, content, ifMatch, true)
}

// LoadRescueAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions before loading the saved rescue configuration.
func (s *Store) LoadRescueAsPlantClassIfMatch(sessionID, plantClass string, ifMatch []string) (string, error) {
	return s.loadRescueAsPlantClassIfMatch(sessionID, plantClass, ifMatch, true)
}

// RollbackAsPlantClassIfMatch atomically verifies session ownership and
// If-Match preconditions under the store write lock before restoring rollback
// slot n into the candidate, returning the post-rollback candidate ETag.
func (s *Store) RollbackAsPlantClassIfMatch(sessionID, plantClass string, n int, ifMatch []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureWritableLocked(); err != nil {
		return "", err
	}
	if err := s.ensureHolderLocked(sessionID); err != nil {
		return "", err
	}
	if s.candidate == nil {
		return "", fmt.Errorf("not in configuration mode")
	}
	if err := s.checkCandidateIfMatchLocked(ifMatch); err != nil {
		return "", err
	}
	s.touchConfigLockLocked()

	if n == 0 {
		s.candidate = s.active.Clone()
		s.bumpCandidateGenLocked()
		s.dirty = false
		return s.candidateETagLocked(), nil
	}

	entry, err := s.rollbackEntry(n)
	if err != nil {
		return "", err
	}
	target := entry.Config.Clone()
	config.StampChangedEventPlantClasses(s.candidate, target, plantClass)
	s.candidate = target
	s.bumpCandidateGenLocked()
	s.dirty = true
	return s.candidateETagLocked(), nil
}

// ConfirmCommitPrincipalAsIfMatch atomically verifies session ownership and
// any If-Match preconditions against the active configuration under the store
// write lock before confirming a pending commit-confirmed window.
func (s *Store) ConfirmCommitPrincipalAsIfMatch(sessionID, principal string, ifMatch []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureHolderLocked(sessionID); err != nil {
		return "", err
	}
	if sessionID != "" && s.confirmTimer != nil && s.effectiveHolderLocked() != sessionID {
		return "", fmt.Errorf("%w", ErrConfigLockedByOther)
	}
	if err := s.checkActiveIfMatchLocked(ifMatch); err != nil {
		return "", err
	}
	cleared, removeErr := s.clearPendingConfirmLocked()
	if !cleared {
		return "", fmt.Errorf("no pending confirmed commit")
	}
	if principal == "" {
		principal = UnknownPrincipal
	}
	s.journalCommitConfirmLocked(principal)
	slog.Info("commit confirmed")
	etag := s.activeETagLocked()
	if removeErr != nil {
		return etag, fmt.Errorf("commit confirmed in memory, but durably clearing the pending "+
			"commit-confirmed record failed (persistence degraded; a restart before the "+
			"background retry heals may roll back): %w", removeErr)
	}
	return etag, nil
}

// CommitReceipt carries the compiled result of a commit promotion together
// with the strong active ETag captured atomically under Store.mu for that exact
// promoted tree (#19946). Carrying this receipt across the store/daemon/API
// boundary prevents a REST commit response from reading a later concurrent
// promotion's ActiveETag after the daemon releases its apply permit.
type CommitReceipt struct {
	Compiled *config.Config
	ETag     string
}

// CommitWithDescriptionGenReceiptAs promotes the candidate under the same
// authority and generation checks as CommitWithDescriptionGenAs and captures
// the promoted tree's strong active ETag under the same Store write lock
// (#19946).
func (s *Store) CommitWithDescriptionGenReceiptAs(
	authority CommitAuthority, description string, expectedGen uint64,
) (CommitReceipt, error) {
	return s.commitWithDescriptionGenReceiptAs(authority, description, expectedGen, true)
}

func (s *Store) commitWithDescriptionGenReceiptAs(
	authority CommitAuthority, description string, expectedGen uint64, wantReceipt bool,
) (CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyCommitAuthorityLocked(authority); err != nil {
		return CommitReceipt{}, err
	}
	if s.candidateGen != expectedGen {
		return CommitReceipt{}, fmt.Errorf("%w (examined generation %d, current %d)",
			ErrCandidateGenerationConflict, expectedGen, s.candidateGen)
	}
	compiled, err := s.commitWithDescriptionLocked(description, authority.JournalPrincipal(), authority.isBootstrapImport())
	if err != nil {
		return CommitReceipt{}, err
	}
	receipt := CommitReceipt{Compiled: compiled}
	if wantReceipt {
		receipt.ETag = s.activeETagLocked()
	}
	return receipt, nil
}

// CommitConfirmedGenAndConfirmReceiptAs promotes the candidate with an
// auto-rollback window under the same authority and generation checks as
// CommitConfirmedGenAndConfirmAs and captures the promoted tree's strong active
// ETag under the same Store write lock (#19946).
func (s *Store) CommitConfirmedGenAndConfirmReceiptAs(
	authority CommitAuthority, minutes int, expectedCandidateGen, expectedConfirmGen uint64,
) (CommitReceipt, error) {
	return s.commitConfirmedGenReceiptAs(authority, minutes, expectedCandidateGen, expectedConfirmGen, true, true)
}

func (s *Store) commitConfirmedGenReceiptAs(
	authority CommitAuthority, minutes int, expectedCandidateGen, expectedConfirmGen uint64, bindConfirmGen, wantReceipt bool,
) (CommitReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyCommitAuthorityLocked(authority); err != nil {
		return CommitReceipt{}, err
	}
	if s.candidateGen != expectedCandidateGen {
		return CommitReceipt{}, fmt.Errorf("%w (examined generation %d, current %d)",
			ErrCandidateGenerationConflict, expectedCandidateGen, s.candidateGen)
	}
	if bindConfirmGen && s.confirmGen != expectedConfirmGen {
		return CommitReceipt{}, fmt.Errorf("%w (examined rollback-window generation %d, current %d)",
			ErrRollbackTargetChanged, expectedConfirmGen, s.confirmGen)
	}
	compiled, err := s.commitConfirmedLocked(minutes, authority.JournalPrincipal())
	if err != nil {
		return CommitReceipt{}, err
	}
	receipt := CommitReceipt{Compiled: compiled}
	if wantReceipt {
		receipt.ETag = s.activeETagLocked()
	}
	return receipt, nil
}
