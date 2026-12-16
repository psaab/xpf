package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

// ErrTraceFileLocked is returned when another live writer (in-process console
// monitor vs persistent traceoptions, or another OS process holding flock)
// already owns the trace file or its archive generation family (#20557).
var ErrTraceFileLocked = errors.New("trace file is already locked by another active writer")

// TraceLockFilePrefix is the reserved sidecar lockfile prefix shared with
// pkg/config and pkg/cli (#20557).
const TraceLockFilePrefix = config.FlowTraceLockFilePrefix

// Trace lock owner classes for in-process writer coordination (#20557).
// Persistent traceoptions reloads within the same daemon process share and
// serialize on the held lock across TraceWriter swap+close; console monitors
// never share a lock with persistent traceoptions or with each other.
const (
	traceLockOwnerPersistent = "traceoptions"
	traceLockOwnerConsole    = "console-monitor"
)

// TraceFileLock coordinates exclusive ownership of a flow-trace file family
// (active basename plus `.N` archive generations) both across OS processes
// via non-blocking flock(2) on a hardened sidecar lockfile and within a single
// process via an owner-aware registry (#20557).
//
// Holding flock on a sidecar lockfile (rather than on the rotated data inode)
// keeps the lock continuously held across active-file renames, generation
// shifts, and #9118 wedge reopens.
type TraceFileLock struct {
	entry    *traceLockEntry
	mu       sync.Mutex
	released bool
}

type traceLockEntry struct {
	key       string
	lockPath  string
	owner     string
	file      *os.File
	refs      int
	writeMu   sync.Mutex
	rotateGen atomic.Uint64
}

var (
	traceLockMu       sync.Mutex
	traceLockRegistry = make(map[string]*traceLockEntry)
)

// traceLockStem strips trailing `.N` (N >= 1) rotation archive suffixes so
// `flow.log`, `flow.log.1`, and `flow.log.2` map onto the same lockfile
// (`.xpf-trace-lock-flow.log`) and cannot collide across rotation generations
// (#20557).
func traceLockStem(name string) string {
	stem := name
	for {
		idx := strings.LastIndexByte(stem, '.')
		if idx <= 0 || idx == len(stem)-1 {
			break
		}
		suffix := stem[idx+1:]
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 1 {
			break
		}
		stem = stem[:idx]
	}
	return stem
}

// ensureTraceDir creates dir 0700 after cleaning trailing slashes and running
// an #8482-style Lstat check so a pre-existing symlink (with or without a
// trailing slash), empty path, or non-directory at dir fails closed rather
// than redirecting O_NOFOLLOW opens beneath it (#20557).
func ensureTraceDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("trace dir must not be empty")
	}
	cleanDir := filepath.Clean(dir)
	if fi, err := os.Lstat(cleanDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("trace dir %s is a symlink; refusing to write root-owned flow telemetry through it (#8482, #16576)", cleanDir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("trace dir %s exists and is not a directory (mode %v); refusing to write flow telemetry (#8482, #16576)", cleanDir, fi.Mode())
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat trace dir %s: %w", cleanDir, err)
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return fmt.Errorf("create trace dir: %w", err)
	}
	return nil
}

// AcquireConsoleTraceFileLock acquires an exclusive cross-process and
// in-process advisory lock for a console `monitor security flow` writer on
// dir/name (#20557). It always rejects any concurrent persistent traceoptions
// writer or second console monitor targeting the same file or its `.N`
// archive generation family.
func AcquireConsoleTraceFileLock(dir, name string) (*TraceFileLock, error) {
	return acquireTraceFileLock(dir, name, traceLockOwnerConsole, false)
}

func acquirePersistentTraceFileLock(dir, name string) (*TraceFileLock, error) {
	return acquireTraceFileLock(dir, name, traceLockOwnerPersistent, true)
}

func acquireTraceFileLock(dir, name, owner string, allowSameOwnerReload bool) (*TraceFileLock, error) {
	if err := sanitizeTraceFileName(name); err != nil {
		return nil, err
	}
	if err := ensureTraceDir(dir); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(dir)
	canonDir := cleanDir
	if abs, err := filepath.Abs(canonDir); err == nil {
		canonDir = abs
	}
	if resolved, err := filepath.EvalSymlinks(canonDir); err == nil {
		canonDir = resolved
	}
	lockName := TraceLockFilePrefix + traceLockStem(name)
	lockPath := filepath.Join(cleanDir, lockName)
	key := filepath.Join(canonDir, lockName)

	traceLockMu.Lock()
	defer traceLockMu.Unlock()

	if existing, ok := traceLockRegistry[key]; ok {
		if allowSameOwnerReload && existing.owner == owner {
			existing.refs++
			return &TraceFileLock{entry: existing}, nil
		}
		return nil, fmt.Errorf("trace file %q already held by active %s writer: %w", name, existing.owner, ErrTraceFileLocked)
	}

	const maxLockVerifyAttempts = 4
	var f *os.File
	for attempt := 0; attempt < maxLockVerifyAttempts; attempt++ {
		cand, fi, err := openTraceLockFile(lockPath)
		if err != nil {
			return nil, err
		}
		if err := flockNonBlocking(cand, name, lockPath); err != nil {
			_ = cand.Close()
			return nil, err
		}
		pathInfo, lerr := os.Lstat(lockPath)
		if lerr == nil && os.SameFile(fi, pathInfo) {
			f = cand
			break
		}
		_ = unix.Flock(int(cand.Fd()), unix.LOCK_UN)
		_ = cand.Close()
		if attempt == maxLockVerifyAttempts-1 {
			if lerr != nil {
				return nil, fmt.Errorf("verify trace lock file %s: %w", lockPath, lerr)
			}
			return nil, fmt.Errorf("trace lock file %s was replaced during lock acquisition", lockPath)
		}
	}

	entry := &traceLockEntry{
		key:      key,
		lockPath: lockPath,
		owner:    owner,
		file:     f,
		refs:     1,
	}
	traceLockRegistry[key] = entry
	return &TraceFileLock{entry: entry}, nil
}

func flockNonBlocking(f *os.File, name, lockPath string) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return fmt.Errorf("trace file %q (%s): %w", name, lockPath, ErrTraceFileLocked)
		}
		return fmt.Errorf("lock trace file %q: %w", name, err)
	}
}

func openTraceLockFile(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open trace lock file %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("trace lock target %s is not a regular file", path)
	}
	if fi.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, nil, fmt.Errorf("tighten trace lock mode %s: %w", path, err)
		}
	}
	return f, fi, nil
}

// LockPath returns the path of the underlying sidecar lockfile.
func (l *TraceFileLock) LockPath() string {
	if l == nil || l.entry == nil {
		return ""
	}
	return l.entry.lockPath
}

// LockWrite serializes file writes and rotations across a same-process
// persistent traceoptions reload handoff.
func (l *TraceFileLock) LockWrite() {
	if l == nil || l.entry == nil {
		return
	}
	l.entry.writeMu.Lock()
}

// UnlockWrite releases the write/rotation mutex acquired by LockWrite.
func (l *TraceFileLock) UnlockWrite() {
	if l == nil || l.entry == nil {
		return
	}
	l.entry.writeMu.Unlock()
}

// RotateGen returns the current rotation generation counter for the locked
// trace file family (#20557). Used across same-process persistent reloads so a
// reloaded writer reopens the fresh active file if the retiring writer rotated
// before closing.
func (l *TraceFileLock) RotateGen() uint64 {
	if l == nil || l.entry == nil {
		return 0
	}
	return l.entry.rotateGen.Load()
}

// NoteRotation advances the rotation generation counter after a successful
// active-file rename (#20557).
func (l *TraceFileLock) NoteRotation() {
	if l == nil || l.entry == nil {
		return
	}
	l.entry.rotateGen.Add(1)
}

// Release releases this writer's claim on the trace file lock. It is safe to
// call multiple times or on a nil receiver. When the last holder releases its
// claim, the kernel flock is unlocked and closed before the registry entry is
// removed so an immediate subsequent Acquire sees the lock free.
func (l *TraceFileLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.released || l.entry == nil {
		l.mu.Unlock()
		return nil
	}
	l.released = true
	entry := l.entry
	l.mu.Unlock()

	traceLockMu.Lock()
	defer traceLockMu.Unlock()

	entry.refs--
	if entry.refs > 0 {
		return nil
	}
	var err error
	if entry.file != nil {
		_ = unix.Flock(int(entry.file.Fd()), unix.LOCK_UN)
		err = entry.file.Close()
		entry.file = nil
	}
	delete(traceLockRegistry, entry.key)
	return err
}
