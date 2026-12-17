// Package fsatomic provides the project's two file-replacement writers
// (#1894): WriteFileAtomic (temp-in-same-dir + rename, namespace
// atomicity only) and WriteFileDurable (the same plus temp-file fsync
// and parent-directory fsync, so the replacement survives power loss).
//
// Persistence classes (see docs/engineering-style.md, "Persistence
// classes"):
//
//   - DurableState — must survive power loss (active config, rollback
//     history, rescue config, master.key, DHCPv6 DUID, frr.conf):
//     use WriteFileDurable.
//   - AtomicGeneratedConfig — regenerated on boot/apply; a torn file is
//     unacceptable but a lost-on-power-cut update is fine (swanctl,
//     Kea, networkd snippets): use WriteFileAtomic. This class exists
//     precisely so hot apply paths never pay an fsync.
//   - BestEffortKernelKnob — procfs/sysfs writes: rename is impossible
//     there. The lifecycle primitive is WriteKernelKnob /
//     WriteKernelKnobVerified plus the KernelKnobs owner registry
//     (kernel_knob.go, #17068): Assert captures the prior on first
//     assert, Release restores it with retry debt. Direct os.WriteFile
//     to a knob outside that primitive is a canary violation.
//
// Semantics shared by both writers (deliberate, reviewed in
// docs/pr/1893-configstore-durability/plan.md):
//
//   - The target INODE is replaced and perm is enforced on every write.
//     This differs from os.WriteFile over an existing file, which keeps
//     the existing inode's mode/owner. Pass WithPreserveExisting to
//     lift ownership (and a stricter-or-equal mode) from an existing
//     target instead (fchmod / fchown on the temp fd, never a path
//     race): the preserved mode is capped at the caller's perm
//     (existing & perm), so preserve can tighten but NEVER widen past
//     the perm the caller requested (#16046). Pass WithOwner(uid,
//     gid) to install the new inode already owned by a specific
//     user/group (fchown the temp fd before rename — required for
//     DurableState authorized_keys so a crash can never leave
//     root-owned keys sshd refuses). If both WithOwner and
//     WithPreserveExisting are set, owner = WithOwner's, mode =
//     preserved-existing's capped at perm.
//   - A symlinked target is replaced by a regular file unless
//     WithResolveSymlinks is passed, in which case the write lands on
//     the resolved target (and, for WriteFileDurable, the directory
//     fsync targets the RESOLVED target's parent).
//   - Hardlinks: rename inherently breaks nlink>1 write-through — other
//     links keep the old inode. No call site in this project hardlinks
//     these files; documented rather than guarded.
//   - The temp file is removed on every failure path before rename.
//     After a crash, leaked ".<base>.tmp-*" temps are possible; writers
//     of frequently-rewritten files should sweep them (configstore's
//     NewDB does).
//
// Durability note: a WriteFileDurable error AFTER the rename (directory
// fsync failure) means the new content is visible in the namespace but
// its durability is unknown. Such a failure is returned as a typed
// *PostRenameSyncError (#5185) so a caller that keeps durable-on-disk
// state in lockstep with applied in-memory state (configstore commit)
// can DISTINGUISH it from a pre-rename failure: a pre-rename error leaves
// the OLD content intact (a clean rejection is correct), whereas the
// post-rename error leaves the NEW content visible — a restart would load
// it — so the caller must converge to the new content rather than report
// a plain rejection. Callers that only treat the write as failed still
// work unchanged: *PostRenameSyncError is a plain error whose Error()
// names the stage and whose Unwrap() exposes the underlying fsync error.
package fsatomic

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// PostRemoveSyncError reports a RemoveDurable failure that happened AFTER
// the unlink completed (or confirmed the file absent) — the parent-directory
// fsync failed (#20335). At this point the file is ALREADY absent from the
// namespace (a reader, or a process restart, sees it missing); only its
// durability across power loss is unknown. Callers that keep sidecar/rollback
// state aligned with the visible namespace distinguish this via errors.As from
// a pre-unlink failure where the file remains present.
type PostRemoveSyncError struct {
	// Path is the target path whose unlink completed before dir fsync failed.
	Path string
	// Err is the underlying directory-fsync error.
	Err error
}

func (e *PostRemoveSyncError) Error() string {
	return fmt.Sprintf("sync dir after remove %s: %v", e.Path, e.Err)
}

func (e *PostRemoveSyncError) Unwrap() error { return e.Err }

// PostRenameSyncError reports a WriteFileDurable failure that happened
// AFTER the rename succeeded — the parent-directory fsync failed (#5185).
// At this point the NEW content is already visible in the namespace (a
// reader, or a daemon restart, sees `data`); only its durability across
// power loss is unknown. This is categorically different from any
// pre-rename failure (create/write/chmod/chown/temp-fsync/close/rename),
// where the rename never happened and the OLD content is intact.
//
// A caller that must keep durable-on-disk state consistent with applied
// in-memory state — configstore Commit/CommitConfirmed — type-asserts on
// this via errors.As to CONVERGE to the new content (make memory/applied
// match what a restart would load) instead of returning a clean rejection
// while the new content is durable on disk. A caller that does not care
// treats it as an opaque error unchanged.
type PostRenameSyncError struct {
	// Path is the target the rename landed on (the new content is visible
	// here).
	Path string
	// Err is the underlying directory-fsync error.
	Err error
}

func (e *PostRenameSyncError) Error() string {
	return fmt.Sprintf("fsatomic: directory fsync after rename to %s failed: %v "+
		"(new content is visible; durability across power loss is unknown)", e.Path, e.Err)
}

// Unwrap exposes the underlying fsync error so errors.Is/As on the wrapped
// cause still works.
func (e *PostRenameSyncError) Unwrap() error { return e.Err }

type options struct {
	preserveExisting bool
	resolveSymlinks  bool
	owner            *ownerIDs
}

// Option configures WriteFileAtomic / WriteFileDurable.
type Option func(*options)

// WithPreserveExisting lifts ownership (and mode, capped at the
// caller's perm) from an existing target file instead of enforcing
// the caller's perm wholesale. Ownership is restored
// with fchown on the temp fd only when it actually differs from the
// temp file's owner; a chown failure is surfaced, never silently
// renamed over a differently-owned target (FRR #1883 semantics).
// The mode is existing & perm: preserve may keep a stricter mode
// (0600 under a 0640 request stays 0600) but never installs a mode
// wider than the caller asked for (#16046 — a legacy 0644 frr.conf
// under a 0640 request lands 0640, not 0644).
func WithPreserveExisting() Option {
	return func(o *options) { o.preserveExisting = true }
}

// WithOwner sets the owner (uid/gid) of the temp file via fchown on the
// open fd BEFORE the rename, so the final path is installed already
// correctly-owned — there is no post-rename chown race. This is the
// mechanism the DurableState authorized_keys writers need: a plain
// WriteFileDurable replaces the target inode with a root-owned temp, and
// a crash before a separate post-rename chown would leave root-owned
// 0600 keys that sshd refuses (EACCES → lockout). WithOwner closes that
// window by owning the inode atomically at install time.
//
// Precedence vs WithPreserveExisting: WithPreserveExisting may lift the
// MODE from an existing target (capped at perm, #16046), but an explicit
// WithOwner always WINS OWNERSHIP. If both are passed, owner =
// WithOwner's uid/gid, mode = preserved-existing's capped at perm.
func WithOwner(uid, gid int) Option {
	return func(o *options) { o.owner = &ownerIDs{uid: uid, gid: gid} }
}

// WithResolveSymlinks resolves a symlinked path to its target before
// writing, so the rename replaces the real file rather than the link.
// A dangling symlink resolves to its (not-yet-existing) destination,
// matching what os.WriteFile through the link would have created.
//
// Security warning (#19532): NEVER pass WithResolveSymlinks for a path whose
// parent directory is writable by a less-privileged user (for example /etc/frr,
// owned by frr:frr). A directory owner can plant or swap symlinks to redirect
// a privileged write, chmod, and chown onto an arbitrary file on the host.
func WithResolveSymlinks() Option {
	return func(o *options) { o.resolveSymlinks = true }
}

// Test seams (#1894 injected-failure tests). Production code must never
// mutate these.
var (
	createTemp = os.CreateTemp
	renameFile = os.Rename
	removeFile = os.Remove
	statFile   = os.Stat
	openDir    = os.Open
	writeTemp  = func(f *os.File, b []byte) (int, error) { return f.Write(b) }
	chmodTemp  = func(f *os.File, m os.FileMode) error { return f.Chmod(m) }
	chownTemp  = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
	syncFile   = func(f *os.File) error { return f.Sync() }
	closeTemp  = func(f *os.File) error { return f.Close() }

	// afterRenameSyncDir is the POST-rename directory-fsync seam (#5185).
	// It is separate from syncFile (which serves the pre-rename temp-file
	// fsync AND SyncDir) so a test can force the durability-sync failure
	// that occurs strictly AFTER a successful rename — the
	// PostRenameSyncError path — without also failing the pre-rename temp
	// fsync. Defaults to SyncDir; production code must never mutate it.
	afterRenameSyncDir = SyncDir

	// afterRemoveSyncDir is the POST-unlink directory-fsync seam for
	// RemoveDurable (#17283). Separate from syncFile so cross-package tests
	// can fail or spy on RemoveDurable's parent-directory fsync without
	// affecting unrelated WriteFileDurable calls. Defaults to SyncDir;
	// production code must never mutate it.
	afterRemoveSyncDir = SyncDir

	// mkdirSyncDir is the directory-fsync seam for MkdirAllDurable and
	// MkdirAllDurableFrom (#19944). Separate from syncFile so tests can fail or
	// observe a specific ancestor fsync during directory establishment.
	// Defaults to SyncDir; production code must never mutate it.
	mkdirSyncDir = SyncDir

	// mkdirAll is the os.MkdirAll seam for MkdirAllDurable / MkdirAllDurableFrom
	// (#19944) so tests can deterministically inject partial mkdir failures.
	mkdirAll = os.MkdirAll
)

// Temp file naming contract (#17293): single source of truth shared by
// fsatomic's own writers and every crash-temp producer/sweeper in the repo.
const (
	tempLeading = "."
	tempMarker  = ".tmp-"
)

// TempPrefix returns the filename prefix fsatomic uses for temporary staging
// files targeting target (a path or base filename):
// "." + filepath.Base(target) + ".tmp-".
//
// Sweepers scoped to one target file should match directory entry names with
// strings.HasPrefix(name, fsatomic.TempPrefix(target)).
func TempPrefix(target string) string {
	return tempLeading + filepath.Base(target) + tempMarker
}

// IsTempName reports whether name is a bare directory-entry filename produced
// by fsatomic's TempPrefix + random suffix naming. It rejects empty names,
// ".", "..", path separators, non-temp names, and names with an empty base
// before the temp marker.
func IsTempName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		return false
	}
	rest, ok := strings.CutPrefix(name, tempLeading)
	if !ok {
		return false
	}
	return strings.LastIndex(rest, tempMarker) > 0
}

// CreateTemp creates a new temporary file in dir using fsatomic's canonical
// temp naming for base (TempPrefix(base) + random suffix). Callers that stage
// a file before a custom publish step (such as link(2) publish of master.key)
// should use CreateTemp rather than hardcoding os.CreateTemp with a duplicated
// pattern, so every fsatomic temp sweep recognizes the file automatically.
func CreateTemp(dir, base string) (*os.File, error) {
	return createTemp(dir, TempPrefix(base))
}

// WriteFileAtomic replaces path with data via create-temp-in-same-dir,
// write, fchmod, close-with-error-check, rename. Namespace atomicity
// only — NO fsync: after a power cut the rename may be lost or land on
// not-yet-flushed data. For the AtomicGeneratedConfig class.
func WriteFileAtomic(path string, data []byte, perm os.FileMode, opts ...Option) error {
	return writeFile(path, data, perm, false, opts...)
}

// WriteFileDurable is WriteFileAtomic plus an fsync of the temp file
// before the rename and an fsync of the (resolved) parent directory
// after it, making both the content and the namespace change durable
// across power loss. For the DurableState class.
func WriteFileDurable(path string, data []byte, perm os.FileMode, opts ...Option) error {
	return writeFile(path, data, perm, true, opts...)
}

// SyncDir fsyncs a directory, making previously-completed renames and
// unlinks inside it durable. Lets a multi-file shuffle (e.g. the
// configstore rollback-slot rewrite + stale-slot cleanup) batch its
// namespace durability into one fsync.
func SyncDir(dir string) error {
	syncStartSeq := pendingMkdirSyncSeq.Load()
	d, err := openDir(dir)
	if err != nil {
		return fmt.Errorf("open dir %s: %w", dir, err)
	}
	defer d.Close()
	// Go's os.File.Sync routes through internal/poll.FD.Fsync, which
	// already retries EINTR (ignoringEINTR) — no extra loop needed.
	if err := syncFile(d); err != nil {
		return fmt.Errorf("fsync dir %s: %w", dir, err)
	}
	clearPendingMkdirSyncIfOlder(dir, syncStartSeq)
	return nil
}

// RemoveDurable unlinks path and fsyncs its parent directory so the removal
// survives power loss (DurableNamespace, #17283).
//
// An absent file (os.ErrNotExist) is NOT an error and STILL fsyncs the parent
// directory (#5835): a caller cannot distinguish "never existed" from "a prior
// call unlinked the file and then its directory fsync failed", so an
// absent-file retry must still reach SyncDir before the removal can be treated
// as durable.
//
// existed reports whether the unlink removed a directory entry (false when the
// unlink returned os.ErrNotExist). A parent-directory fsync failure is returned
// even when existed is false.
func RemoveDurable(path string) (existed bool, err error) {
	if err := removeFile(path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("remove %s: %w", path, err)
		}
	} else {
		existed = true
	}
	if err := afterRemoveSyncDir(filepath.Dir(path)); err != nil {
		return existed, &PostRemoveSyncError{Path: path, Err: err}
	}
	return existed, nil
}

var (
	pendingMkdirSyncMu     sync.Mutex
	pendingMkdirSync       = map[string]uint64{}
	pendingMkdirKeys       []string
	pendingMkdirKeyIdx     = map[string]int{}
	pendingMkdirEvictCur   int
	pendingMkdirSyncSeq    atomic.Uint64
	hasPendingMkdirSync    atomic.Bool
	pendingMkdirEvictBatch = 4
	pendingMkdirStat       = os.Stat
)

// canonicalizeDirPath normalizes dir outside pendingMkdirSyncMu by resolving
// its absolute path and canonicalizing its deepest existing prefix through
// filepath.EvalSymlinks (#19944). This ensures symlinked spellings (e.g.
// /etc/xpf -> /mnt/persist) share the same pending-sync key even before the
// target leaf exists.
func canonicalizeDirPath(dir string) string {
	clean := filepath.Clean(dir)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	cur := clean
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
				parts := make([]string, 0, 1+len(tail))
				parts = append(parts, resolved)
				for i := len(tail) - 1; i >= 0; i-- {
					parts = append(parts, tail[i])
				}
				return filepath.Clean(filepath.Join(parts...))
			}
			return clean
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// resolvePathUnderAnchor resolves dir's deepest existing prefix through
// filepath.EvalSymlinks and verifies that both the existing prefix and the
// final target path stay inside cleanAnchor (#19944). Rejects dangling
// symlinks and intermediate symlinks that escape cleanAnchor.
func resolvePathUnderAnchor(cleanAnchor, dir string) (string, error) {
	absDir := filepath.Clean(dir)
	if abs, err := filepath.Abs(absDir); err == nil {
		absDir = abs
	}
	cur := absDir
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolvedExisting, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return "", fmt.Errorf("fsatomic: MkdirAllDurableFrom resolve existing prefix %s: %w", cur, rerr)
			}
			resolvedExisting = filepath.Clean(resolvedExisting)
			if !isSameOrDescendant(cleanAnchor, resolvedExisting) {
				return "", fmt.Errorf("fsatomic: MkdirAllDurableFrom target %s resolves via %s outside durable ancestor %s", dir, resolvedExisting, cleanAnchor)
			}
			parts := make([]string, 0, 1+len(tail))
			parts = append(parts, resolvedExisting)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			resolvedDir := filepath.Clean(filepath.Join(parts...))
			if !isSameOrDescendant(cleanAnchor, resolvedDir) {
				return "", fmt.Errorf("fsatomic: MkdirAllDurableFrom target %s is outside durable ancestor %s", dir, cleanAnchor)
			}
			return resolvedDir, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("fsatomic: MkdirAllDurableFrom target %s has no existing prefix under %s", dir, cleanAnchor)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isSameOrDescendant(anchor, target string) bool {
	rel, err := filepath.Rel(anchor, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// deletePendingMkdirKeyLocked removes key from pendingMkdirSync and the O(1)
// round-robin eviction key index (#20898). Caller must hold pendingMkdirSyncMu.
func deletePendingMkdirKeyLocked(key string) {
	delete(pendingMkdirSync, key)
	if idx, ok := pendingMkdirKeyIdx[key]; ok {
		last := len(pendingMkdirKeys) - 1
		if idx != last {
			moved := pendingMkdirKeys[last]
			pendingMkdirKeys[idx] = moved
			pendingMkdirKeyIdx[moved] = idx
		}
		pendingMkdirKeys = pendingMkdirKeys[:last]
		delete(pendingMkdirKeyIdx, key)
	}
}

func recordPendingMkdirSync(dirs []string) (uint64, map[string]bool) {
	if len(dirs) == 0 {
		return pendingMkdirSyncSeq.Load(), nil
	}
	keys := make([]string, len(dirs))
	for i, d := range dirs {
		keys[i] = canonicalizeDirPath(d)
	}
	prior := make(map[string]bool, len(keys))
	pendingMkdirSyncMu.Lock()
	seq := pendingMkdirSyncSeq.Add(1)
	for _, k := range keys {
		if _, existed := pendingMkdirSync[k]; existed {
			prior[k] = true
		} else {
			pendingMkdirKeyIdx[k] = len(pendingMkdirKeys)
			pendingMkdirKeys = append(pendingMkdirKeys, k)
		}
		if pendingMkdirSync[k] < seq {
			pendingMkdirSync[k] = seq
		}
	}
	hasPendingMkdirSync.Store(true)
	pendingMkdirSyncMu.Unlock()
	return seq, prior
}

func clearPendingMkdirSyncIfOlder(dir string, maxSeq uint64) {
	if !hasPendingMkdirSync.Load() {
		return
	}
	key := canonicalizeDirPath(dir)
	pendingMkdirSyncMu.Lock()
	if recorded, ok := pendingMkdirSync[key]; ok && recorded <= maxSeq {
		deletePendingMkdirKeyLocked(key)
		hasPendingMkdirSync.Store(len(pendingMkdirSync) > 0)
	}
	pendingMkdirSyncMu.Unlock()
}

// evictMissingPendingMkdirSyncs probes a bounded round-robin batch of pending
// sync paths so an unrelated healthy existing-directory call does O(1) work
// regardless of how many live sync-failed paths are retained, while deleted
// stale entries are still deterministically evicted (#20898).
func evictMissingPendingMkdirSyncs() {
	if !hasPendingMkdirSync.Load() {
		return
	}
	type entry struct {
		key string
		seq uint64
	}
	batch := pendingMkdirEvictBatch
	if batch <= 0 {
		batch = 4
	}
	pendingMkdirSyncMu.Lock()
	n := len(pendingMkdirKeys)
	if n == 0 {
		hasPendingMkdirSync.Store(false)
		pendingMkdirSyncMu.Unlock()
		return
	}
	if batch > n {
		batch = n
	}
	if pendingMkdirEvictCur >= n {
		pendingMkdirEvictCur = 0
	}
	snap := make([]entry, 0, batch)
	for i := 0; i < batch; i++ {
		k := pendingMkdirKeys[(pendingMkdirEvictCur+i)%n]
		snap = append(snap, entry{key: k, seq: pendingMkdirSync[k]})
	}
	pendingMkdirEvictCur = (pendingMkdirEvictCur + batch) % n
	pendingMkdirSyncMu.Unlock()

	var missing []entry
	for _, e := range snap {
		if _, err := pendingMkdirStat(e.key); os.IsNotExist(err) {
			missing = append(missing, e)
		}
	}
	if len(missing) == 0 {
		return
	}
	pendingMkdirSyncMu.Lock()
	for _, e := range missing {
		if curSeq, ok := pendingMkdirSync[e.key]; ok && curSeq == e.seq {
			deletePendingMkdirKeyLocked(e.key)
		}
	}
	hasPendingMkdirSync.Store(len(pendingMkdirSync) > 0)
	pendingMkdirSyncMu.Unlock()
}

// reconcileFailedMkdirPending drops only debt newly introduced by this failed
// mkdir attempt: any path that already carried pending sync debt before this
// call (prior[key]) is preserved so an unsuccessful sibling mkdir cannot cancel
// an earlier unsynced directory entry (#20600).
func reconcileFailedMkdirPending(created []string, parent string, preSeq uint64, prior map[string]bool) {
	if len(created) == 0 {
		return
	}
	anyCreated := false
	for _, c := range created {
		if _, err := os.Stat(c); err == nil {
			anyCreated = true
		} else if os.IsNotExist(err) {
			if !prior[canonicalizeDirPath(c)] {
				clearPendingMkdirSyncIfOlder(c, preSeq)
			}
		}
	}
	if !anyCreated && !prior[canonicalizeDirPath(parent)] {
		clearPendingMkdirSyncIfOlder(parent, preSeq)
	}
}

func resetPendingMkdirSync() {
	pendingMkdirSyncMu.Lock()
	clear(pendingMkdirSync)
	pendingMkdirKeys = nil
	clear(pendingMkdirKeyIdx)
	pendingMkdirEvictCur = 0
	hasPendingMkdirSync.Store(false)
	pendingMkdirSyncMu.Unlock()
}

func collectPendingMkdirSyncs(cleanDir string) []string {
	if !hasPendingMkdirSync.Load() {
		return nil
	}
	// Build the canonical ancestor chain OUTSIDE pendingMkdirSyncMu so we
	// never hold the mutex across filepath.Abs / os.Getwd / EvalSymlinks.
	var ancestors []string
	p := canonicalizeDirPath(cleanDir)
	for {
		ancestors = append(ancestors, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}

	pendingMkdirSyncMu.Lock()
	if len(pendingMkdirSync) == 0 {
		hasPendingMkdirSync.Store(false)
		pendingMkdirSyncMu.Unlock()
		return nil
	}
	var pending []string
	for _, a := range ancestors {
		if _, ok := pendingMkdirSync[a]; ok {
			pending = append(pending, a)
		}
	}
	pendingMkdirSyncMu.Unlock()

	if len(pending) == 0 {
		// Evict any deleted ephemeral entries so stale paths never pin the
		// atomic fast-path flag open indefinitely (#19944).
		evictMissingPendingMkdirSyncs()
	}
	return pending
}

func syncMkdirChain(dirs []string) error {
	if len(dirs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(dirs))
	type target struct {
		raw string
		key string
	}
	ordered := make([]target, 0, len(dirs))
	for _, d := range dirs {
		key := canonicalizeDirPath(d)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		ordered = append(ordered, target{raw: d, key: key})
	}
	for i, t := range ordered {
		syncStartSeq := pendingMkdirSyncSeq.Load()
		if err := mkdirSyncDir(t.raw); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				clearPendingMkdirSyncIfOlder(t.key, syncStartSeq)
			} else {
				rem := make([]string, len(ordered)-i)
				for j := i; j < len(ordered); j++ {
					rem[j-i] = ordered[j].raw
				}
				recordPendingMkdirSync(rem)
			}
			return err
		}
		clearPendingMkdirSyncIfOlder(t.key, syncStartSeq)
	}
	return nil
}

// MkdirAllDurable is os.MkdirAll plus an fsync of every directory whose
// entry set the call may have changed: each newly-created level and the
// deepest pre-existing ancestor (which gained the topmost new entry).
// Without this, a DurableState file written into a just-created
// directory can survive a power cut while the directory itself does not
// — fsyncing a file's parent (WriteFileDurable) persists the file's
// entry in that directory, not the directory's own entry in ITS parent
// (Codex code-r1 High on PR #1900).
//
// Pending sync debt is recorded BEFORE os.MkdirAll exposes newly created
// directories (with a monotonic sequence guard against concurrent SyncDir
// completion) so neither a concurrent caller nor a retry after a failed
// SyncDir can bypass parent-entry durability via the existing-path fast path
// (#19944). Independently established paths with no pending failure degrade
// to plain MkdirAll with zero fsyncs. For cold establishment across process
// restarts, use MkdirAllDurableFrom anchored at a known-durable ancestor.
func MkdirAllDurable(dir string, perm os.FileMode) error {
	if dir == "" {
		return mkdirAll(dir, perm)
	}
	// Record the levels that do not exist yet, deepest first, before
	// creating anything. A racing creator only makes this list an
	// overestimate, which costs harmless extra fsyncs.
	var created []string
	p := filepath.Clean(dir)
	for {
		if _, err := os.Stat(p); err == nil {
			break
		}
		created = append(created, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	var (
		preDebt  []string
		preSeq   uint64
		prePrior map[string]bool
	)
	if len(created) > 0 {
		preDebt = make([]string, 0, len(created)+1)
		preDebt = append(preDebt, created...)
		preDebt = append(preDebt, p)
		preSeq, prePrior = recordPendingMkdirSync(preDebt)
	}
	if err := mkdirAll(dir, perm); err != nil {
		// Reconcile pre-recorded debt: drop levels that still do not exist
		// (and p if nothing was created and p had no prior debt), while
		// retaining any shallow levels created before mkdirAll failed plus any
		// pre-existing unpaid debt (#19944, #20600).
		reconcileFailedMkdirPending(created, p, preSeq, prePrior)
		return err
	}
	if len(created) == 0 {
		pending := collectPendingMkdirSyncs(p)
		if len(pending) == 0 {
			return nil
		}
		return syncMkdirChain(pending)
	}
	// Re-bump debt sequence AFTER mkdirAll completes so any concurrent SyncDir
	// that started between pre-recording and mkdirAll completion has
	// syncStartSeq < postMkdirSeq and cannot prematurely clear the debt (#19944).
	recordPendingMkdirSync(preDebt)
	// Each new level's entry lives in its parent: fsync the new levels
	// deepest-first plus the pre-existing ancestor p and any still-pending
	// ancestors from an earlier failed attempt (#19944).
	toSync := make([]string, 0, len(created)+1)
	toSync = append(toSync, created...)
	toSync = append(toSync, p)
	toSync = append(toSync, collectPendingMkdirSyncs(p)...)
	return syncMkdirChain(toSync)
}

// MkdirAllDurableFrom establishes dir under a known-durable ancestor directory
// (#19944). Unlike MkdirAllDurable — which takes the zero-fsync fast path for
// an already-existing directory when no in-process sync debt is recorded —
// MkdirAllDurableFrom always fsyncs every directory from dir up through
// durableAncestor (inclusive), even when dir and intermediate levels already
// exist. This closes the cold-establishment retry gap across process restarts
// after a prior mkdir-succeeded / parent-fsync-failed attempt.
//
// Both durableAncestor and dir's deepest existing prefix are canonicalized via
// filepath.EvalSymlinks so legitimate symlinked parents work while
// intermediate symlinks escaping durableAncestor are rejected fail-closed.
func MkdirAllDurableFrom(durableAncestor, dir string, perm os.FileMode) error {
	if durableAncestor == "" || dir == "" {
		return fmt.Errorf("fsatomic: MkdirAllDurableFrom requires non-empty ancestor and target dir")
	}
	absAnchor := filepath.Clean(durableAncestor)
	if abs, err := filepath.Abs(absAnchor); err == nil {
		absAnchor = abs
	}
	fi, serr := os.Stat(absAnchor)
	if serr != nil {
		return fmt.Errorf("fsatomic: MkdirAllDurableFrom durable ancestor %s: %w", durableAncestor, serr)
	}
	if !fi.IsDir() {
		return fmt.Errorf("fsatomic: MkdirAllDurableFrom durable ancestor %s is not a directory", durableAncestor)
	}
	cleanAnchor, err := filepath.EvalSymlinks(absAnchor)
	if err != nil {
		return fmt.Errorf("fsatomic: MkdirAllDurableFrom canonicalize durable ancestor %s: %w", durableAncestor, err)
	}
	cleanAnchor = filepath.Clean(cleanAnchor)

	resolvedDir, err := resolvePathUnderAnchor(cleanAnchor, dir)
	if err != nil {
		return err
	}

	// Track missing levels and pre-record sync debt BEFORE mkdirAll exposes
	// newly created directories, matching MkdirAllDurable's concurrency and
	// partial-failure invariants (#19944).
	var created []string
	preParent := resolvedDir
	for {
		if _, err := os.Stat(preParent); err == nil {
			break
		}
		created = append(created, preParent)
		if preParent == cleanAnchor {
			break
		}
		next := filepath.Dir(preParent)
		if next == preParent {
			break
		}
		preParent = next
	}
	var (
		preDebt  []string
		preSeq   uint64
		prePrior map[string]bool
	)
	if len(created) > 0 {
		preDebt = make([]string, 0, len(created)+1)
		preDebt = append(preDebt, created...)
		preDebt = append(preDebt, preParent)
		preSeq, prePrior = recordPendingMkdirSync(preDebt)
	}

	if err := mkdirAll(resolvedDir, perm); err != nil {
		reconcileFailedMkdirPending(created, preParent, preSeq, prePrior)
		return err
	}
	if len(preDebt) > 0 {
		// Re-bump debt sequence AFTER mkdirAll completes so a concurrent
		// SyncDir started before mkdirAll finished cannot clear this debt (#19944).
		recordPendingMkdirSync(preDebt)
	}

	var chain []string
	p := resolvedDir
	for {
		chain = append(chain, p)
		if p == cleanAnchor {
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			return fmt.Errorf("fsatomic: MkdirAllDurableFrom target %s did not reach durable ancestor %s", dir, durableAncestor)
		}
		p = parent
	}
	chain = append(chain, collectPendingMkdirSyncs(cleanAnchor)...)
	return syncMkdirChain(chain)
}

// resolveSymlinkTarget returns the path the write should land on when
// symlink resolution is requested. EvalSymlinks succeeds only when the
// whole chain exists; for a *dangling* final symlink, fall back to
// Readlink so the write creates the link's destination (what writing
// through the link would have done). A non-symlink path is returned
// as-is. Lifted verbatim from pkg/frr's atomicWriteFile (#1883).
func resolveSymlinkTarget(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	if linkDest, lerr := os.Readlink(path); lerr == nil {
		if filepath.IsAbs(linkDest) {
			return linkDest
		}
		return filepath.Join(filepath.Dir(path), linkDest)
	}
	return path
}

type ownerIDs struct {
	uid, gid int
}

func fileOwner(fi os.FileInfo) (ownerIDs, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ownerIDs{}, false
	}
	return ownerIDs{uid: int(st.Uid), gid: int(st.Gid)}, true
}

func tempOwner(f *os.File) (ownerIDs, bool) {
	fi, err := f.Stat()
	if err != nil {
		return ownerIDs{}, false
	}
	return fileOwner(fi)
}

func writeFile(path string, data []byte, perm os.FileMode, durable bool, opts ...Option) error {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	target := path
	if o.resolveSymlinks {
		target = resolveSymlinkTarget(path)
	}

	mode := perm
	var (
		setOwner bool
		owner    ownerIDs
	)
	if o.preserveExisting {
		if fi, err := statFile(target); err == nil {
			// #16046: never widen beyond the caller's perm. Capping
			// (existing & perm) keeps a stricter operator mode
			// (0600 & 0640 = 0600) while stripping any bit the
			// caller did not grant (0644 & 0640 = 0640, so routing
			// secrets in a legacy world-readable frr.conf do not
			// stay world-readable on every managed apply).
			mode = fi.Mode().Perm() & perm
			if ids, ok := fileOwner(fi); ok {
				setOwner = true
				owner = ids
			}
		}
	}
	// WithOwner always wins ownership (explicit beats preserved-existing);
	// the capped mode lifted by WithPreserveExisting above is left untouched.
	if o.owner != nil {
		setOwner = true
		owner = *o.owner
	}

	dir := filepath.Dir(target)
	tmp, err := CreateTemp(dir, target)
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	n, err := writeTemp(tmp, data)
	if err != nil {
		_ = closeTemp(tmp)
		return fmt.Errorf("write temp file: %w", err)
	}
	// #9898 F-115: assert the write count. os.File.Write already reports a
	// short count as an error (os/file.go), so in production this is
	// defense-in-depth rather than a reachable truncation — but the seam
	// is the contract, and a seam that silently accepts n != len(data)
	// would install a truncated file with success returned. Fail here, so
	// the rename below can never publish a short temp over a good target.
	if n != len(data) {
		_ = closeTemp(tmp)
		return fmt.Errorf("write temp file: short write (%d of %d bytes with nil error) — "+
			"refusing to install a truncated file", n, len(data))
	}
	// Mode/ownership on the open fd (fchmod/fchown) before rename: the
	// final path never appears with a transient mode and there is no
	// path race on the temp name.
	if err := chmodTemp(tmp, mode); err != nil {
		_ = closeTemp(tmp)
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if setOwner {
		if cur, ok := tempOwner(tmp); !ok || cur != owner {
			if err := chownTemp(tmp, owner.uid, owner.gid); err != nil {
				_ = closeTemp(tmp)
				return fmt.Errorf("chown temp file to %d:%d: %w", owner.uid, owner.gid, err)
			}
		}
	}
	if durable {
		// Flush data+metadata before the rename so the rename can never
		// surface a zero-length/partial file after power loss. EINTR is
		// retried inside the stdlib (internal/poll ignoringEINTR).
		if err := syncFile(tmp); err != nil {
			_ = closeTemp(tmp)
			return fmt.Errorf("sync temp file: %w", err)
		}
	}
	if err := closeTemp(tmp); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := renameFile(tmpName, target); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, target, err)
	}
	cleanup = false
	if durable {
		// Make the rename itself durable. Uses the RESOLVED target's
		// parent — with WithResolveSymlinks the symlink's own directory
		// is irrelevant to where the namespace change happened. A failure
		// HERE is post-rename: the new content is already visible in the
		// namespace, so wrap it in *PostRenameSyncError (#5185) — the old
		// content is gone and a caller must not report a clean rejection.
		if err := afterRenameSyncDir(dir); err != nil {
			return &PostRenameSyncError{Path: target, Err: err}
		}
	}
	return nil
}
