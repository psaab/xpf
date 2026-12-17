// Package nicjournal persists pre-attachment host NIC settings before xpf
// mutates hardware (channels, ring sizes, GRO/LRO/TSO offload flags,
// promiscuous mode, XDP attachment) so settings are restored on graceful
// shutdown OR automatically recovered on startup after an abnormal exit
// (SIGKILL / panic).
package nicjournal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultJournalPath is the runtime journal location under /run (cleared on
// reboot, matching kernel NIC state lifetime).
const DefaultJournalPath = "/run/xpf/nic-journal.json"

// ChannelState captures pre-attachment ethtool channel counts.
type ChannelState struct {
	Combined int `json:"combined,omitempty"`
	RX       int `json:"rx,omitempty"`
	TX       int `json:"tx,omitempty"`
}

// RingState captures pre-attachment ethtool RX/TX ring descriptor depths.
type RingState struct {
	RXPending uint32 `json:"rx_pending,omitempty"`
	TXPending uint32 `json:"tx_pending,omitempty"`
}

// CoalesceState captures pre-mutation ethtool -C interrupt-coalescence settings
// so crash recovery can restore adaptive/usecs values after SIGKILL (#20270).
type CoalesceState struct {
	AdaptiveRX bool `json:"adaptive_rx"`
	AdaptiveTX bool `json:"adaptive_tx"`
	RXUsecs    int  `json:"rx_usecs"`
	TXUsecs    int  `json:"tx_usecs"`
}

// NicSnapshot records the original host NIC settings prior to xpf mutation.
type NicSnapshot struct {
	Ifname      string         `json:"ifname"`
	Ifindex     int            `json:"ifindex"`
	PID         int            `json:"pid"`
	PIDStart    uint64         `json:"pid_start"`
	RecordedAt  time.Time      `json:"recorded_at"`
	Channels    *ChannelState  `json:"channels,omitempty"`
	Rings       *RingState     `json:"rings,omitempty"`
	Coalesce    *CoalesceState `json:"coalesce,omitempty"`
	FeaturesOn  []string       `json:"features_on,omitempty"`
	Promisc     *bool          `json:"promisc,omitempty"`
	XDPAttached bool           `json:"xdp_attached,omitempty"`
}

func (s NicSnapshot) isEmpty() bool {
	return s.Channels == nil && s.Rings == nil && s.Coalesce == nil && len(s.FeaturesOn) == 0 && s.Promisc == nil && !s.XDPAttached
}

// JournalFile is the on-disk JSON schema for /run/xpf/nic-journal.json.
type JournalFile struct {
	Version int                    `json:"version"`
	Entries map[string]NicSnapshot `json:"entries"`
}

// RestoreAction describes the outcome of recovering or restoring one entry.
type RestoreAction string

const (
	ActionRestored         RestoreAction = "restored"
	ActionSkippedAlive     RestoreAction = "skipped-alive-owner"
	ActionDroppedRecreated RestoreAction = "dropped-recreated-or-gone"
	ActionFailed           RestoreAction = "failed"
)

// RestoreReport summarizes the result of restoring or recovering one NIC entry.
type RestoreReport struct {
	Ifname string
	Action RestoreAction
	Hint   string
	Err    error
}

// NicOps abstracts host NIC inspection and restoration so the journal can be
// driven against real Linux interfaces or hermetic test doubles.
type NicOps interface {
	Ifindex(ifname string) (int, error)
	ProcStartTime(pid int) (uint64, error)
	RestoreChannels(ifname string, ch ChannelState) error
	RestoreRings(ifname string, rings RingState) error
	RestoreFeatures(ifname string, featuresOn []string) error
	RestorePromisc(ifname string, on bool) error
	DetachXDP(ifname string) error
}

// ContextNicOps is optionally implemented by NicOps backends that honor a
// caller-provided context deadline/cancellation during bounded shutdown
// restoration (#19808).
type ContextNicOps interface {
	RestoreChannelsContext(ctx context.Context, ifname string, ch ChannelState) error
	RestoreRingsContext(ctx context.Context, ifname string, rings RingState) error
	RestoreFeaturesContext(ctx context.Context, ifname string, featuresOn []string) error
}

// CoalesceNicOps is optionally implemented by NicOps backends that restore
// ethtool -C interrupt-coalescence parameters (#20270).
type CoalesceNicOps interface {
	RestoreCoalesceContext(ctx context.Context, ifname string, c CoalesceState) error
}

// Journal coordinates flocked, atomic persistence and recovery of NIC mutations.
type Journal struct {
	mu      sync.Mutex
	path    string
	ops     NicOps
	pidFn   func() int
	nowFn   func() time.Time
	entries map[string]NicSnapshot
}

// NewJournal opens or initializes a crash-recovery journal at path.
func NewJournal(path string, ops NicOps) (*Journal, error) {
	if path == "" {
		path = DefaultJournalPath
	}
	if ops == nil {
		ops = NewLinuxNicOps()
	}
	j := &Journal{
		path:    path,
		ops:     ops,
		pidFn:   os.Getpid,
		nowFn:   time.Now,
		entries: make(map[string]NicSnapshot),
	}
	err := j.withFileLock(false, func() error {
		return j.loadLocked()
	})
	if err != nil {
		return nil, err
	}
	return j, nil
}

// Path returns the backing journal file path.
func (j *Journal) Path() string { return j.path }

// Snapshot returns a copy of the currently recorded journal entries.
func (j *Journal) Snapshot() map[string]NicSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make(map[string]NicSnapshot, len(j.entries))
	for k, v := range j.entries {
		out[k] = cloneSnapshot(v)
	}
	return out
}

// Record persists pre-attachment settings for snap.Ifname BEFORE mutating
// hardware. Holds an exclusive flock across reload -> merge -> atomic write
// and stages in-memory state so a failed write never corrupts j.entries.
func (j *Journal) Record(snap NicSnapshot) error {
	if err := ValidateIfname(snap.Ifname); err != nil {
		return fmt.Errorf("nicjournal: %w", err)
	}
	ifi, err := j.ops.Ifindex(snap.Ifname)
	if err != nil {
		return fmt.Errorf("nicjournal: lookup ifindex %q: %w", snap.Ifname, err)
	}
	pid := j.pidFn()
	pidStart, err := j.ops.ProcStartTime(pid)
	if err != nil || pidStart == 0 {
		return fmt.Errorf("nicjournal: read proc starttime for pid %d: %w", pid, err)
	}

	snap.Ifindex = ifi
	snap.PID = pid
	snap.PIDStart = pidStart
	if snap.RecordedAt.IsZero() {
		snap.RecordedAt = j.nowFn().UTC()
	}

	return j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		staged := cloneEntries(j.entries)
		merged := cloneSnapshot(snap)
		if prev, ok := staged[snap.Ifname]; ok && prev.Ifindex == ifi {
			// Merge original pre-xpf values both for repeated Records by the
			// same process AND when inheriting an un-restored stale entry left
			// by a dead owner after partial recovery failure (#20270).
			if (prev.PID == pid && prev.PIDStart == pidStart) || !j.ownerAlive(prev.PID, prev.PIDStart) {
				merged = mergeOriginalSnapshot(prev, snap)
				merged.PID = pid
				merged.PIDStart = pidStart
			}
		}
		staged[snap.Ifname] = merged
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
}

// RecordCoalesce persists pre-mutation coalescence settings for ifname and
// reports whether this call newly recorded Coalesce (false when an existing
// same-owner or inherited dead-owner entry already preserved an earlier
// Coalesce snapshot, so callers must not forget it on a failed ethtool -C,
// #20270).
func (j *Journal) RecordCoalesce(ifname string, state CoalesceState) (recordedNew bool, err error) {
	if err := ValidateIfname(ifname); err != nil {
		return false, fmt.Errorf("nicjournal: %w", err)
	}
	ifi, err := j.ops.Ifindex(ifname)
	if err != nil {
		return false, fmt.Errorf("nicjournal: lookup ifindex %q: %w", ifname, err)
	}
	pid := j.pidFn()
	pidStart, err := j.ops.ProcStartTime(pid)
	if err != nil || pidStart == 0 {
		return false, fmt.Errorf("nicjournal: read proc starttime for pid %d: %w", pid, err)
	}
	cp := state
	snap := NicSnapshot{
		Ifname:     ifname,
		Ifindex:    ifi,
		PID:        pid,
		PIDStart:   pidStart,
		RecordedAt: j.nowFn().UTC(),
		Coalesce:   &cp,
	}
	err = j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		staged := cloneEntries(j.entries)
		merged := cloneSnapshot(snap)
		hadCoalesce := false
		if prev, ok := staged[ifname]; ok && prev.Ifindex == ifi {
			if (prev.PID == pid && prev.PIDStart == pidStart) || !j.ownerAlive(prev.PID, prev.PIDStart) {
				hadCoalesce = prev.Coalesce != nil
				merged = mergeOriginalSnapshot(prev, snap)
				merged.PID = pid
				merged.PIDStart = pidStart
			}
		}
		staged[ifname] = merged
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		recordedNew = !hadCoalesce
		return nil
	})
	return recordedNew, err
}

// Forget removes an interface entry owned by the current process.
func (j *Journal) Forget(ifname string) error {
	if err := ValidateIfname(ifname); err != nil {
		return fmt.Errorf("nicjournal: %w", err)
	}
	pid := j.pidFn()
	return j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		cur, ok := j.entries[ifname]
		if !ok || cur.PID != pid {
			return nil
		}
		staged := cloneEntries(j.entries)
		delete(staged, ifname)
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
}

// ForgetFeatures removes only the specified feature names from ifname's journal
// entry (preserving saved channels/rings/promisc/XDP), deleting the entry only
// when no saved fields remain.
func (j *Journal) ForgetFeatures(ifname string, features []string) error {
	if err := ValidateIfname(ifname); err != nil {
		return fmt.Errorf("nicjournal: %w", err)
	}
	if len(features) == 0 {
		return nil
	}
	drop := make(map[string]bool, len(features))
	for _, f := range features {
		drop[f] = true
	}
	pid := j.pidFn()
	return j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		cur, ok := j.entries[ifname]
		if !ok || cur.PID != pid {
			return nil
		}
		staged := cloneEntries(j.entries)
		kept := make([]string, 0, len(cur.FeaturesOn))
		for _, f := range cur.FeaturesOn {
			if !drop[f] {
				kept = append(kept, f)
			}
		}
		cur.FeaturesOn = kept
		if cur.isEmpty() {
			delete(staged, ifname)
		} else {
			staged[ifname] = cur
		}
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
}

// ForgetCoalesce removes the saved coalescence state from ifname's journal
// entry (preserving other fields), deleting the entry only when empty (#20270).
func (j *Journal) ForgetCoalesce(ifname string) error {
	if err := ValidateIfname(ifname); err != nil {
		return fmt.Errorf("nicjournal: %w", err)
	}
	pid := j.pidFn()
	return j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		cur, ok := j.entries[ifname]
		if !ok || cur.PID != pid || cur.Coalesce == nil {
			return nil
		}
		staged := cloneEntries(j.entries)
		cur.Coalesce = nil
		if cur.isEmpty() {
			delete(staged, ifname)
		} else {
			staged[ifname] = cur
		}
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
}

// nicIdentityStatus classifies a live interface-index check against a journaled
// NicSnapshot (#20673, #20675).
type nicIdentityStatus int

const (
	nicIdentityMatch nicIdentityStatus = iota
	nicIdentityReplaced
	nicIdentityAbsent
	nicIdentityIndeterminate
)

// verifyLiveIdentity compares the live kernel ifindex of snap.Ifname against
// snap.Ifindex, distinguishing a confirmed same-device match, a confirmed
// replacement (different ifindex), confirmed absence (ENOENT), and an
// indeterminate lookup failure (transient sysfs I/O or parse error) so
// transient errors never discard recovery records and clean restores never
// mutate a replacement NIC reusing the same name (#20673, #20675).
func (j *Journal) verifyLiveIdentity(snap NicSnapshot) (nicIdentityStatus, error) {
	idx, err := j.ops.Ifindex(snap.Ifname)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
			return nicIdentityAbsent, nil
		}
		return nicIdentityIndeterminate, fmt.Errorf("read live ifindex for %s: %w", snap.Ifname, err)
	}
	if idx != snap.Ifindex {
		return nicIdentityReplaced, nil
	}
	return nicIdentityMatch, nil
}

// Restore restores a single interface's original settings. On partial failure,
// only successfully restored fields are cleared so failed fields remain
// journaled for retry. Verifies live ifindex before mutating hardware so a
// replacement NIC reusing the same name never inherits retired settings
// (#20673).
func (j *Journal) Restore(ifname string) RestoreReport {
	var snap NicSnapshot
	var found bool
	if err := j.withFileLock(false, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		snap, found = j.entries[ifname]
		return nil
	}); err != nil {
		return RestoreReport{Ifname: ifname, Action: ActionFailed, Err: err}
	}
	if !found {
		return RestoreReport{Ifname: ifname, Action: ActionDroppedRecreated}
	}

	status, idErr := j.verifyLiveIdentity(snap)
	switch status {
	case nicIdentityReplaced, nicIdentityAbsent:
		if err := j.commitRemaining(snap, nil); err != nil {
			return RestoreReport{Ifname: ifname, Action: ActionFailed, Hint: RestoreHint(snap), Err: err}
		}
		return RestoreReport{Ifname: ifname, Action: ActionDroppedRecreated}
	case nicIdentityIndeterminate:
		return RestoreReport{Ifname: ifname, Action: ActionFailed, Hint: RestoreHint(snap), Err: idErr}
	}

	rep, remaining := j.applyRestore(snap)
	if err := j.commitRemaining(snap, remaining); err != nil && rep.Err == nil {
		rep.Action = ActionFailed
		rep.Err = err
	}
	return rep
}

// RestoreAll restores every entry owned by the current process (graceful
// shutdown). Un-restored fields on partial failure stay journaled.
func (j *Journal) RestoreAll() []RestoreReport {
	return j.RestoreAllContext(context.Background())
}

// RestoreAllContext restores every entry owned by the current process while
// honoring ctx cancellation/deadlines so bounded daemon shutdown never stalls.
func (j *Journal) RestoreAllContext(ctx context.Context) []RestoreReport {
	if ctx == nil {
		ctx = context.Background()
	}
	pid := j.pidFn()
	var mine []NicSnapshot
	if err := j.withFileLock(false, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		for _, snap := range j.entries {
			if snap.PID == pid {
				mine = append(mine, cloneSnapshot(snap))
			}
		}
		return nil
	}); err != nil {
		return []RestoreReport{{Action: ActionFailed, Err: err}}
	}
	sort.Slice(mine, func(i, k int) bool { return mine[i].Ifname < mine[k].Ifname })

	reports := make([]RestoreReport, 0, len(mine))
	for _, snap := range mine {
		if err := ctx.Err(); err != nil {
			reports = append(reports, RestoreReport{
				Ifname: snap.Ifname,
				Action: ActionFailed,
				Hint:   RestoreHint(snap),
				Err:    err,
			})
			continue
		}
		status, idErr := j.verifyLiveIdentity(snap)
		switch status {
		case nicIdentityReplaced, nicIdentityAbsent:
			if err := j.commitRemaining(snap, nil); err != nil {
				reports = append(reports, RestoreReport{
					Ifname: snap.Ifname,
					Action: ActionFailed,
					Hint:   RestoreHint(snap),
					Err:    err,
				})
			} else {
				reports = append(reports, RestoreReport{
					Ifname: snap.Ifname,
					Action: ActionDroppedRecreated,
				})
			}
			continue
		case nicIdentityIndeterminate:
			reports = append(reports, RestoreReport{
				Ifname: snap.Ifname,
				Action: ActionFailed,
				Hint:   RestoreHint(snap),
				Err:    idErr,
			})
			continue
		}
		rep, remaining := j.applyRestoreContext(ctx, snap)
		if err := j.commitRemaining(snap, remaining); err != nil && rep.Err == nil {
			rep.Action = ActionFailed
			rep.Err = err
		}
		reports = append(reports, rep)
	}
	return reports
}

// AdoptForHitless atomically transfers ownership of journal entries left by a
// departing daemon during a planned hitless restart (matching prevPID /
// prevStart, or any non-alive entry if prevPID == 0) to the current process so
// live pinned XDP links and NIC settings are preserved across restart without
// losing future crash-recovery coverage (#19808).
func (j *Journal) AdoptForHitless(prevPID int, prevStart uint64) (int, error) {
	pid := j.pidFn()
	pidStart, err := j.ops.ProcStartTime(pid)
	if err != nil || pidStart == 0 {
		return 0, fmt.Errorf("nicjournal: read proc starttime for pid %d: %w", pid, err)
	}
	adopted := 0
	var indeterminateErrs []error
	err = j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		if len(j.entries) == 0 {
			return nil
		}
		staged := cloneEntries(j.entries)
		changed := false
		for ifname, snap := range staged {
			if prevPID > 0 && (snap.PID != prevPID || (prevStart != 0 && snap.PIDStart != prevStart)) {
				continue
			}
			status, idErr := j.verifyLiveIdentity(snap)
			switch status {
			case nicIdentityReplaced, nicIdentityAbsent:
				delete(staged, ifname)
				changed = true
				continue
			case nicIdentityIndeterminate:
				// Retain the journal entry untouched on transient sysfs/read
				// errors so a subsequent retry can adopt or restore it (#20675).
				indeterminateErrs = append(indeterminateErrs, idErr)
				continue
			}
			snap.PID = pid
			snap.PIDStart = pidStart
			staged[ifname] = snap
			adopted++
			changed = true
		}
		if !changed {
			return nil
		}
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
	if err != nil {
		return adopted, err
	}
	if len(indeterminateErrs) > 0 {
		return adopted, errors.Join(indeterminateErrs...)
	}
	return adopted, nil
}

// RecoverStale sweeps entries left behind by dead daemons (SIGKILL/panic) and
// restores each NIC before new ports attach. Verifies (PID, PIDStart) identity
// before deleting/updating any entry, and retains un-restored fields on partial
// hardware failure.
func (j *Journal) RecoverStale() []RestoreReport {
	var snaps []NicSnapshot
	if err := j.withFileLock(false, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		snaps = make([]NicSnapshot, 0, len(j.entries))
		for _, s := range j.entries {
			snaps = append(snaps, cloneSnapshot(s))
		}
		return nil
	}); err != nil {
		return []RestoreReport{{Action: ActionFailed, Err: err}}
	}
	sort.Slice(snaps, func(i, k int) bool { return snaps[i].Ifname < snaps[k].Ifname })

	var reports []RestoreReport
	for _, snap := range snaps {
		if j.ownerAlive(snap.PID, snap.PIDStart) {
			reports = append(reports, RestoreReport{
				Ifname: snap.Ifname,
				Action: ActionSkippedAlive,
			})
			continue
		}
		status, idErr := j.verifyLiveIdentity(snap)
		switch status {
		case nicIdentityReplaced, nicIdentityAbsent:
			_ = j.commitRemaining(snap, nil)
			reports = append(reports, RestoreReport{
				Ifname: snap.Ifname,
				Action: ActionDroppedRecreated,
			})
			continue
		case nicIdentityIndeterminate:
			// Retain indeterminate entries in the journal for retry instead of
			// discarding saved original NIC settings (#20675).
			reports = append(reports, RestoreReport{
				Ifname: snap.Ifname,
				Action: ActionFailed,
				Hint:   RestoreHint(snap),
				Err:    idErr,
			})
			continue
		}
		rep, remaining := j.applyRestore(snap)
		if err := j.commitRemaining(snap, remaining); err != nil && rep.Err == nil {
			rep.Action = ActionFailed
			rep.Err = err
		}
		reports = append(reports, rep)
	}
	return reports
}

// commitRemaining atomically removes or replaces snap ONLY if the on-disk entry
// still belongs to the same (PID, PIDStart, Ifindex) owner.
func (j *Journal) commitRemaining(orig NicSnapshot, remaining *NicSnapshot) error {
	return j.withFileLock(true, func() error {
		if err := j.loadLocked(); err != nil {
			return err
		}
		cur, ok := j.entries[orig.Ifname]
		if !ok || cur.PID != orig.PID || cur.PIDStart != orig.PIDStart || cur.Ifindex != orig.Ifindex {
			return nil
		}
		staged := cloneEntries(j.entries)
		if remaining == nil || remaining.isEmpty() {
			delete(staged, orig.Ifname)
		} else {
			staged[orig.Ifname] = cloneSnapshot(*remaining)
		}
		if err := j.writeAtomic(staged); err != nil {
			return err
		}
		j.entries = staged
		return nil
	})
}

func (j *Journal) ownerAlive(pid int, recordedStart uint64) bool {
	if pid <= 0 || recordedStart == 0 {
		return false
	}
	nowStart, err := j.ops.ProcStartTime(pid)
	if err != nil {
		return false
	}
	return nowStart == recordedStart
}

func (j *Journal) applyRestore(snap NicSnapshot) (RestoreReport, *NicSnapshot) {
	return j.applyRestoreContext(context.Background(), snap)
}

func (j *Journal) applyRestoreContext(ctx context.Context, snap NicSnapshot) (RestoreReport, *NicSnapshot) {
	if ctx == nil {
		ctx = context.Background()
	}
	cops, hasCtxOps := j.ops.(ContextNicOps)
	rem := NicSnapshot{
		Ifname:     snap.Ifname,
		Ifindex:    snap.Ifindex,
		PID:        snap.PID,
		PIDStart:   snap.PIDStart,
		RecordedAt: snap.RecordedAt,
	}
	var errs []error
	if snap.XDPAttached {
		if err := ctx.Err(); err != nil {
			rem.XDPAttached = true
			errs = append(errs, fmt.Errorf("detach xdp: %w", err))
		} else if err := j.ops.DetachXDP(snap.Ifname); err != nil {
			rem.XDPAttached = true
			errs = append(errs, fmt.Errorf("detach xdp: %w", err))
		}
	}
	if snap.Channels != nil {
		var err error
		if hasCtxOps {
			err = cops.RestoreChannelsContext(ctx, snap.Ifname, *snap.Channels)
		} else if err = ctx.Err(); err == nil {
			err = j.ops.RestoreChannels(snap.Ifname, *snap.Channels)
		}
		if err != nil {
			ch := *snap.Channels
			rem.Channels = &ch
			errs = append(errs, fmt.Errorf("restore channels: %w", err))
		}
	}
	if snap.Rings != nil {
		var err error
		if hasCtxOps {
			err = cops.RestoreRingsContext(ctx, snap.Ifname, *snap.Rings)
		} else if err = ctx.Err(); err == nil {
			err = j.ops.RestoreRings(snap.Ifname, *snap.Rings)
		}
		if err != nil {
			r := *snap.Rings
			rem.Rings = &r
			errs = append(errs, fmt.Errorf("restore rings: %w", err))
		}
	}
	if snap.Coalesce != nil {
		var err error
		if coalOps, ok := j.ops.(CoalesceNicOps); ok {
			err = coalOps.RestoreCoalesceContext(ctx, snap.Ifname, *snap.Coalesce)
		} else {
			err = errors.New("coalesce restore unsupported by nic ops")
		}
		if err != nil {
			c := *snap.Coalesce
			rem.Coalesce = &c
			errs = append(errs, fmt.Errorf("restore coalesce: %w", err))
		}
	}
	if len(snap.FeaturesOn) > 0 {
		var err error
		if hasCtxOps {
			err = cops.RestoreFeaturesContext(ctx, snap.Ifname, snap.FeaturesOn)
		} else if err = ctx.Err(); err == nil {
			err = j.ops.RestoreFeatures(snap.Ifname, snap.FeaturesOn)
		}
		if err != nil {
			rem.FeaturesOn = append([]string(nil), snap.FeaturesOn...)
			errs = append(errs, fmt.Errorf("restore features: %w", err))
		}
	}
	if snap.Promisc != nil {
		if err := ctx.Err(); err != nil {
			p := *snap.Promisc
			rem.Promisc = &p
			errs = append(errs, fmt.Errorf("restore promisc: %w", err))
		} else if err := j.ops.RestorePromisc(snap.Ifname, *snap.Promisc); err != nil {
			p := *snap.Promisc
			rem.Promisc = &p
			errs = append(errs, fmt.Errorf("restore promisc: %w", err))
		}
	}
	if len(errs) > 0 {
		return RestoreReport{
			Ifname: snap.Ifname,
			Action: ActionFailed,
			Hint:   RestoreHint(rem),
			Err:    errors.Join(errs...),
		}, &rem
	}
	return RestoreReport{
		Ifname: snap.Ifname,
		Action: ActionRestored,
	}, nil
}

// RestoreHint returns operator-executable commands to manually restore snap.
func RestoreHint(snap NicSnapshot) string {
	var cmds []string
	if snap.XDPAttached {
		if snap.Ifindex > 0 {
			cmds = append(cmds, fmt.Sprintf("rm -f %s/xdp_%d; ip link set dev %s xdp off", defaultLinkPinDir, snap.Ifindex, snap.Ifname))
		} else {
			cmds = append(cmds, fmt.Sprintf("ip link set dev %s xdp off", snap.Ifname))
		}
	}
	if snap.Channels != nil && snap.Channels.Combined > 0 {
		cmds = append(cmds, fmt.Sprintf("ethtool -L %s combined %d", snap.Ifname, snap.Channels.Combined))
	}
	if snap.Rings != nil && (snap.Rings.RXPending > 0 || snap.Rings.TXPending > 0) {
		cmds = append(cmds, fmt.Sprintf("ethtool -G %s rx %d tx %d", snap.Ifname, snap.Rings.RXPending, snap.Rings.TXPending))
	}
	if snap.Coalesce != nil {
		adaptRX, adaptTX := "off", "off"
		if snap.Coalesce.AdaptiveRX {
			adaptRX = "on"
		}
		if snap.Coalesce.AdaptiveTX {
			adaptTX = "on"
		}
		cmds = append(cmds, fmt.Sprintf("ethtool -C %s adaptive-rx %s adaptive-tx %s rx-usecs %d tx-usecs %d",
			snap.Ifname, adaptRX, adaptTX, snap.Coalesce.RXUsecs, snap.Coalesce.TXUsecs))
	}
	if len(snap.FeaturesOn) > 0 {
		parts := make([]string, 0, len(snap.FeaturesOn))
		for _, f := range snap.FeaturesOn {
			if flag, ok := groOffloadFlag[f]; ok {
				f = flag
			}
			parts = append(parts, f+" on")
		}
		cmds = append(cmds, fmt.Sprintf("ethtool -K %s %s", snap.Ifname, strings.Join(parts, " ")))
	}
	if snap.Promisc != nil {
		state := "off"
		if *snap.Promisc {
			state = "on"
		}
		cmds = append(cmds, fmt.Sprintf("ip link set dev %s promisc %s", snap.Ifname, state))
	}
	return strings.Join(cmds, "; ")
}

func (j *Journal) withFileLock(exclusive bool, fn func() error) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	dir := filepath.Dir(j.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("nicjournal: mkdir %q: %w", dir, err)
	}
	lockPath := j.path + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("nicjournal: open lock %q: %w", lockPath, err)
	}
	defer func() { _ = lf.Close() }()

	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err := unix.Flock(int(lf.Fd()), how); err != nil {
		return fmt.Errorf("nicjournal: flock %q: %w", lockPath, err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()
	return fn()
}

func (j *Journal) loadLocked() error {
	raw, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		j.entries = make(map[string]NicSnapshot)
		return nil
	}
	if err != nil {
		return fmt.Errorf("nicjournal: read %q: %w", j.path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		j.entries = make(map[string]NicSnapshot)
		return nil
	}
	var jf JournalFile
	if err := json.Unmarshal(raw, &jf); err != nil {
		return fmt.Errorf("nicjournal: decode %q: %w", j.path, err)
	}
	if jf.Entries == nil {
		jf.Entries = make(map[string]NicSnapshot)
	}
	j.entries = jf.Entries
	return nil
}

func (j *Journal) writeAtomic(entries map[string]NicSnapshot) error {
	dir := filepath.Dir(j.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("nicjournal: mkdir %q: %w", dir, err)
	}
	jf := JournalFile{Version: 1, Entries: entries}
	data, err := json.MarshalIndent(jf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d.%s", filepath.Base(j.path), os.Getpid(), hex.EncodeToString(randBytes[:])))
	fd, err := unix.Open(tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, j.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	return errors.Join(syncErr, closeErr)
}

func mergeOriginalSnapshot(prev, next NicSnapshot) NicSnapshot {
	out := cloneSnapshot(prev)
	if out.Channels == nil && next.Channels != nil {
		ch := *next.Channels
		out.Channels = &ch
	}
	if out.Rings == nil && next.Rings != nil {
		r := *next.Rings
		out.Rings = &r
	}
	if out.Coalesce == nil && next.Coalesce != nil {
		c := *next.Coalesce
		out.Coalesce = &c
	}
	if out.Promisc == nil && next.Promisc != nil {
		p := *next.Promisc
		out.Promisc = &p
	}
	if next.XDPAttached {
		out.XDPAttached = true
	}
	if len(next.FeaturesOn) > 0 {
		seen := make(map[string]bool, len(out.FeaturesOn))
		for _, f := range out.FeaturesOn {
			seen[f] = true
		}
		for _, f := range next.FeaturesOn {
			if !seen[f] {
				out.FeaturesOn = append(out.FeaturesOn, f)
				seen[f] = true
			}
		}
		sort.Strings(out.FeaturesOn)
	}
	return out
}

func cloneEntries(src map[string]NicSnapshot) map[string]NicSnapshot {
	out := make(map[string]NicSnapshot, len(src))
	for k, v := range src {
		out[k] = cloneSnapshot(v)
	}
	return out
}

func cloneSnapshot(s NicSnapshot) NicSnapshot {
	out := s
	if s.Channels != nil {
		ch := *s.Channels
		out.Channels = &ch
	}
	if s.Rings != nil {
		r := *s.Rings
		out.Rings = &r
	}
	if s.Coalesce != nil {
		c := *s.Coalesce
		out.Coalesce = &c
	}
	if s.Promisc != nil {
		p := *s.Promisc
		out.Promisc = &p
	}
	if len(s.FeaturesOn) > 0 {
		out.FeaturesOn = append([]string(nil), s.FeaturesOn...)
	}
	return out
}

// ParseProcStatStartTime parses field 22 (starttime) from /proc/<pid>/stat,
// safely skipping parenthesized comm names containing spaces or ')'.
func ParseProcStatStartTime(statText string) (uint64, error) {
	idx := strings.LastIndexByte(statText, ')')
	if idx < 0 {
		return 0, errors.New("malformed /proc/pid/stat")
	}
	fields := strings.Fields(statText[idx+1:])
	if len(fields) < 20 {
		return 0, errors.New("short /proc/pid/stat")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}
