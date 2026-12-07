package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// #9530: during a control-link partition both nodes self-elect RG0 primary and
// both stores are writable. A commit made on the node that later yields is then
// replaced by the winner's older config on heal: SyncApply had no notion of a
// commit the peer never held, so it returned nil and the commit survived only in
// the loser's rollback history.
//
// A node cannot tell that from its own history alone. "Active differs from the
// last sync" is also true after every routine RG0 failover in which the old
// primary committed, and "a push was written" proves nothing in the heal window
// itself, because the peer is still primary there and rejects it. So the store
// keeps a mark instead:
//   - every local promotion of the active config marks the new active as
//     UNSHARED (persisted, so a restart before the heal does not lose it).
//     #9530 marked only promotions made while the peer was unreachable;
//     #15212 marks all of them, because a reachable peer may still fail to
//     apply the pushed generation. The mark is sticky: a later local
//     commit carries it to the new active;
//   - the daemon stamps the carrying wire generation when it pushes exactly
//     that content (NoteActivePushedAtGeneration) and clears the mark only
//     on a positive config-apply ACK at or beyond that generation
//     (NotePeerConfigApplyAck). A queued write or a NACK never clears it.
//     In the dual-active heal window the peer still reads primary and
//     rejects the push, so no ACK arrives and the mark stays;
//   - a peer sync that replaces a still-unshared active records a
//     SyncDivergence and logs it at Error. The discarded config is in rollback
//     history, and ConfigSyncDivergence names its slot.

// unsharedRecord marks the active config as holding a local commit the cluster
// peer has not been shown to hold.
type unsharedRecord struct {
	Digest string    `json:"digest"`
	At     time.Time `json:"at"`
	// CarryingGen is the config generation whose push carries this exact
	// content (#15212). 0 means no push has carried it yet (a partition
	// commit, or content not yet pushed). The daemon clears the mark only
	// on a positive config-apply ACK >= CarryingGen; a queued socket write
	// or a NACK is not proof the peer holds the content.
	CarryingGen uint64 `json:"carrying_gen,omitempty"`
	// Discarded, when present, is a peer sync divergence (#15142): the
	// unshared local commit DiscardedDigest was replaced by
	// AdoptedDigest at At. The record itself persists until the
	// replacement is durable (see reconcilePersistedUnsharedLocked);
	// Discarded records the alarm durably before writeActive runs.
	Discarded *discardedRecord `json:"discarded,omitempty"`
}

// discardedRecord is the durable form of SyncDivergence (#15142).
type discardedRecord struct {
	DiscardedDigest string    `json:"discarded_digest"`
	DiscardedAt     time.Time `json:"discarded_at"`
	AdoptedDigest   string    `json:"adopted_digest"`
	At              time.Time `json:"at"`
}

// SyncDivergence describes a peer config sync that replaced an active config
// holding a local commit the peer never held (#9530).
type SyncDivergence struct {
	// DiscardedDigest identifies the replaced config, now in rollback history.
	DiscardedDigest string
	// DiscardedAt is when the unshared local commit was made.
	DiscardedAt time.Time
	// AdoptedDigest identifies the peer's config that replaced it.
	AdoptedDigest string
	// At is when the sync replaced it.
	At time.Time
}

func (db *DB) unsharedPath() string {
	return filepath.Join(db.dir, "unshared.json")
}

// WriteUnshared persists the unshared-commit mark durably, through the same seam
// as the commit-confirmed state.
func (db *DB) WriteUnshared(rec *unsharedRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := rbWriteFileDurable(db.unsharedPath(), data, 0600); err != nil {
		return fmt.Errorf("persist unshared-commit mark: %w", err)
	}
	return nil
}

// ReadUnshared loads the unshared-commit mark, or (nil, nil) when none is
// persisted. A record without a digest names nothing and is rejected.
func (db *DB) ReadUnshared() (*unsharedRecord, error) {
	// Bounded, and refusing a non-regular file, like every other authoritative
	// read in this package (#8597).
	data, err := ReadBoundedFile(db.unsharedPath(), MaxConfigSize)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read unshared-commit mark: %w", err)
	}
	var rec unsharedRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("parse unshared-commit mark: %w", err)
	}
	if rec.Digest == "" {
		return nil, errors.New("unshared-commit mark has no digest")
	}
	if rec.Discarded != nil && rec.Discarded.DiscardedDigest == "" {
		return nil, errors.New("discarded record has no discarded digest")
	}
	return &rec, nil
}

// DeleteUnshared removes the mark and syncs the directory, so a crash cannot
// replay a mark that was already cleared. Routes through fsatomic.RemoveDurable
// (#17283) so an absent retry still fsyncs the parent directory (#5835).
func (db *DB) DeleteUnshared() error {
	if _, err := fsatomic.RemoveDurable(db.unsharedPath()); err != nil {
		return fmt.Errorf("delete unshared-commit mark: %w", err)
	}
	return nil
}

func activeTreeDigest(tree *config.ConfigTree) string {
	if tree == nil {
		return ""
	}
	return configTextDigest(tree.Format())
}

// SetPeerReachableFn wires the cluster peer's reachability (#9530). The store
// calls it under s.mu on every local promotion of the active config, so it must
// not call back into the store. A standalone store leaves it nil and never marks
// anything.
func (s *Store) SetPeerReachableFn(fn func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerReachableFn = fn
}

// noteLocalActivePromotionLocked runs after every LOCAL promotion of the active
// config: commit, commit confirmed, and the commit-confirmed timeout rollback.
// Callers hold s.mu.
func (s *Store) noteLocalActivePromotionLocked() {
	// The active config changed after a divergence alarm, so the alarm no longer
	// describes what this node runs. Clear any persisted discarded record
	// with it (#15142); the sticky re-mark below then names the new active
	// if it is itself unshared.
	if s.unshared != nil && s.unshared.Discarded != nil {
		s.setUnsharedLocked(nil)
	}
	s.divergence = nil
	if s.peerReachableFn == nil && s.unshared == nil {
		return
	}
	// #15212: mark EVERY local promotion, not only those made while the peer
	// is unreachable. Reachability proves only that a push can be queued; the
	// standby may still fail to apply that generation, and an unplanned RG0
	// takeover before a successful re-push would then silently replace the
	// commit. The mark clears only on a positive config-apply ACK at or
	// beyond the carrying generation (NotePeerConfigApplyAck). CarryingGen
	// resets to 0 here: the new active has not been carried by any push yet.
	// A standalone store (nil peerReachableFn, no prior mark) never marks.
	s.setUnsharedLocked(&unsharedRecord{Digest: activeTreeDigest(s.active), At: time.Now().UTC()})
}

func (s *Store) setUnsharedLocked(rec *unsharedRecord) {
	s.unshared = rec
	if rec == nil {
		if err := s.db.DeleteUnshared(); err != nil {
			slog.Warn("configstore: could not remove the unshared-commit mark", "err", err, "issue", "#15142")
		}
		return
	}
	if err := s.db.WriteUnshared(rec); err != nil {
		slog.Warn("configstore: could not persist the unshared-commit mark; it holds for this process only",
			"err", err, "issue", "#9530")
	}
}

func (s *Store) clearUnsharedLocked() {
	// #15142: a pending-discard record is reduced to its bare discarded
	// form, never deleted: the divergence alarm must survive until the
	// replacement is durable and beyond. Its bare form (Digest ==
	// AdoptedDigest) can no longer classify as a divergence.
	if s.unsharedPendingDiscard() {
		d := s.unshared.Discarded
		s.setUnsharedLocked(&unsharedRecord{Digest: d.AdoptedDigest, At: d.At, Discarded: d})
		return
	}
	if s.unshared == nil {
		return
	}
	s.setUnsharedLocked(nil)
}

// NoteActiveSharedWithPeer records that pushedText was queued to a peer able
// to apply it (#9530, #15212). It NO LONGER clears the mark: a socket write
// is not proof the peer holds the content. The mark clears only on a
// positive config-apply ACK (NotePeerConfigApplyAck). Kept as a no-clear
// stamp for callers without a wire generation.
func (s *Store) NoteActiveSharedWithPeer(pushedText string) {
	s.NoteActivePushedAtGeneration(pushedText, 0)
}

// NoteActivePushedAtGeneration records that pushedText was queued at wire
// generation gen. When pushedText is exactly the marked content, the mark's
// CarryingGen advances to gen (never regresses). It does NOT clear the mark.
func (s *Store) NoteActivePushedAtGeneration(pushedText string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unshared == nil || s.unshared.Discarded != nil {
		return
	}
	if configTextDigest(pushedText) != s.unshared.Digest {
		return
	}
	if gen <= s.unshared.CarryingGen {
		return
	}
	rec := *s.unshared
	rec.CarryingGen = gen
	s.setUnsharedLocked(&rec)
}

// NotePeerConfigApplyAck clears the unshared mark when the peer positively
// acknowledged applying a generation at or beyond the carrying generation
// of the marked content (#15212). A stale ACK (< CarryingGen), an ACK with
// no push carrying the marked content (CarryingGen == 0), or gen == 0 never
// clears. A NACK never reaches here and must never clear.
func (s *Store) NotePeerConfigApplyAck(gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unshared == nil || gen == 0 || s.unshared.CarryingGen == 0 {
		return
	}
	if gen < s.unshared.CarryingGen {
		return
	}
	s.clearUnsharedLocked()
}

// syncClassification is the pure result of comparing a peer config with the
// active tree and any local-unshared mark. State changes are applied only
// after SyncApplyGated's final authority gate accepts promotion.
type syncClassification struct {
	divergence    *SyncDivergence
	clearUnshared bool
}

// classifySyncLocked decides, before a peer sync replaces the active config,
// whether the replacement discards a local commit the peer never held. Callers
// hold s.mu. It is deliberately side-effect free so a refusing promotion gate
// cannot clear the local-unshared mark or its persisted record.
func (s *Store) classifySyncLocked(incomingDigest, activeDigest string) syncClassification {
	if s.unshared == nil {
		return syncClassification{}
	}
	in := incomingDigest
	switch {
	case s.unshared.Discarded != nil && s.unshared.Digest == s.unshared.Discarded.AdoptedDigest:
		// Bare discarded form (#15142): the marked commit was already
		// discarded and its replacement is durable. No sync can discard
		// it again; recordSyncDivergenceLocked(nil) clears the alarm
		// when a different config arrives.
		return syncClassification{}
	case in == s.unshared.Digest:
		// The peer holds exactly the marked content, so it was shared after all.
		return syncClassification{clearUnshared: true}
	case activeDigest != s.unshared.Digest:
		// The mark describes content this node no longer runs, for example after
		// a boot-time commit-confirmed revert. It names nothing the sync discards.
		return syncClassification{clearUnshared: true}
	}
	return syncClassification{divergence: &SyncDivergence{
		DiscardedDigest: s.unshared.Digest,
		DiscardedAt:     s.unshared.At,
		AdoptedDigest:   in,
		At:              time.Now().UTC(),
	}}
}

// applySyncClassificationLocked applies the state transition calculated
// before promotion. Callers hold s.mu and invoke it only after the active
// snapshot is published: clearing an unshared mark performs durable I/O and
// must not delay the swap after SyncApplyGated's final authority gate.
func (s *Store) applySyncClassificationLocked(c syncClassification) {
	if c.clearUnshared {
		s.clearUnsharedLocked()
	}
}

// recordSyncDivergenceLocked runs after a peer sync promoted its config. d is
// classifySyncLocked's result for that sync. Callers hold s.mu.
func (s *Store) recordSyncDivergenceLocked(d *SyncDivergence, activeDigest string) {
	if d == nil {
		// A different config arriving after an alarm means the operator acted on
		// the winner; the same config re-pushed keeps the alarm. A pending
		// discard is not cleared here: its replacement is not yet durable.
		if s.unsharedPendingDiscard() {
			return
		}
		if s.divergence != nil && s.divergence.AdoptedDigest != activeDigest {
			s.setUnsharedLocked(nil)
			s.divergence = nil
		}
		return
	}
	// #15142: persist the discarded state BEFORE SyncApply writes the
	// replacement active config, and keep the on-disk record (now carrying
	// Discarded) until that replacement is durable. Only the in-memory
	// unshared mark is consumed here; clearUnsharedLocked would durably
	// delete the record before writeActive, recreating #9530 silently on
	// a restart after a failed or interrupted heal.
	s.setUnsharedLocked(&unsharedRecord{
		Digest: s.unshared.Digest, At: s.unshared.At,
		Discarded: &discardedRecord{
			DiscardedDigest: d.DiscardedDigest, DiscardedAt: d.DiscardedAt,
			AdoptedDigest: d.AdoptedDigest, At: d.At,
		},
	})
	s.divergence = d
	slog.Error("configstore: a peer config sync replaced a local commit the peer never held; "+
		"the discarded config is rollback 1",
		"discarded_digest", d.DiscardedDigest, "committed_at", d.DiscardedAt,
		"adopted_digest", d.AdoptedDigest, "issue", "#9530")
}

// unsharedPendingDiscard reports whether an in-memory record still waits
// for its replacement config to become durable (#15142): it carries a
// Discarded whose adopted config is not yet the record's own Digest.
// The bare form (Digest == Discarded.AdoptedDigest) is the durable
// alarm left after the replacement landed. Callers hold s.mu.
func (s *Store) unsharedPendingDiscard() bool {
	return s.unshared != nil && s.unshared.Discarded != nil &&
		s.unshared.Digest != s.unshared.Discarded.AdoptedDigest
}

// reconcilePersistedUnsharedLocked runs after a durable write of the
// current active config (SyncApply success or the persist-retry heal).
// A pending-discard record whose AdoptedDigest matches the now-durable
// active is reduced to a bare discarded record (Digest=AdoptedDigest,
// which can never re-classify as a divergence); any other record is
// left untouched. Callers hold s.mu.
func (s *Store) reconcilePersistedUnsharedLocked() {
	if !s.unsharedPendingDiscard() {
		return
	}
	discarded := s.unshared.Discarded
	if discarded.AdoptedDigest != activeTreeDigest(s.active) {
		return
	}
	s.setUnsharedLocked(&unsharedRecord{
		Digest: discarded.AdoptedDigest, At: discarded.At,
		Discarded: discarded,
	})
}

// ConfigSyncDivergence reports the last divergence a peer sync caused (#9530),
// with the rollback slot that holds the discarded config now. The slot moves as
// later configs push history, and is 0 once the config has aged out of it.
func (s *Store) ConfigSyncDivergence() (SyncDivergence, int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.divergence == nil {
		return SyncDivergence{}, 0, false
	}
	slot := 0
	for i, e := range s.history.List() {
		if e != nil && e.Config != nil && activeTreeDigest(e.Config) == s.divergence.DiscardedDigest {
			slot = i + 1
			break
		}
	}
	return *s.divergence, slot, true
}

// ConfigSyncDivergenceAlarm renders the last divergence as one alarm line for
// `show system alarms`, or "" when there is none (#9530).
func (s *Store) ConfigSyncDivergenceAlarm() string {
	div, slot, ok := s.ConfigSyncDivergence()
	if !ok {
		return ""
	}
	where := fmt.Sprintf("rollback %d", slot)
	if slot == 0 {
		where = "no longer in rollback history"
	}
	return fmt.Sprintf("config sync replaced a local commit the cluster peer never held "+
		"(committed %s, replaced %s); the discarded config is %s",
		div.DiscardedAt.Format(time.RFC3339), div.At.Format(time.RFC3339), where)
}

// loadUnsharedMarkLocked restores the mark at boot. Callers hold s.mu.
// rawActiveDigest is activeTreeDigest(tree) captured BEFORE Store.Load applied
// tolerant-load normalizations (#1373, #1798, #19479); when normalization
// changed the effective active digest, a mark binding rawActiveDigest is
// rebound to activeTreeDigest(s.active) so upgrade boots neither lose genuine
// SyncDivergence detection nor wedge push+ACK clearing.
func (s *Store) loadUnsharedMarkLocked(rawActiveDigest string) {
	rec, err := s.db.ReadUnshared()
	if err != nil {
		slog.Warn("configstore: ignoring an unreadable unshared-commit mark", "err", err, "issue", "#9530")
		return
	}
	s.unshared = rec
	activeDigest := activeTreeDigest(s.active)
	if rec != nil && rawActiveDigest != "" && activeDigest != rawActiveDigest {
		if rec.Discarded == nil && rec.Digest == rawActiveDigest {
			rebound := *rec
			rebound.Digest = activeDigest
			s.setUnsharedLocked(&rebound)
			rec = &rebound
		} else if rec.Discarded != nil && rec.Discarded.AdoptedDigest == rawActiveDigest {
			d := *rec.Discarded
			d.AdoptedDigest = activeDigest
			rebound := &unsharedRecord{
				Digest: activeDigest, At: d.At, Discarded: &d,
			}
			s.setUnsharedLocked(rebound)
			rec = rebound
		}
	}
	if rec != nil && rec.Discarded != nil {
		d := rec.Discarded
		s.divergence = &SyncDivergence{
			DiscardedDigest: d.DiscardedDigest, DiscardedAt: d.DiscardedAt,
			AdoptedDigest: d.AdoptedDigest, At: d.At,
		}
		// If the persisted active already IS the adopted config, the
		// replacement reached disk before the crash: reduce the record
		// to its durable alarm form so it cannot re-classify. Otherwise
		// the replacement never landed; keep Digest so the re-sync (or
		// the retry heal through reconcile) re-raises / completes it.
		if activeDigest == d.AdoptedDigest && rec.Digest != d.AdoptedDigest {
			s.setUnsharedLocked(&unsharedRecord{
				Digest: d.AdoptedDigest, At: d.At, Discarded: d,
			})
		}
	}
}
