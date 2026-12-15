// conf_write_19532.go — Descriptor-bound, no-follow read/plan/durable-write
// primitives for frr.conf (#19532).
//
// Security invariant (#19532):
// On Debian/Ubuntu appliances, /etc/frr is owned by frr:frr (the unprivileged
// FRR daemon user). Because uid frr controls the directory entries in /etc/frr,
// it can unlink /etc/frr/frr.conf and plant or atomically swap symlinks,
// hardlinks, FIFOs, oversized sparse files, or temp entries at any moment.
// Root-privileged xpfd MUST NEVER follow a symlink at frr.conf (or its parent
// directory) on read, stat/plan, write, or strip:
//   - Parent dir is opened once with O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC.
//   - Existing frr.conf is opened relative to dirfd with
//     O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, fstat-verified S_IFREG with
//     Nlink == 1 and size <= maxFRRConfBytes (64 MiB, bounding sparse-file OOM),
//     and read (via io.LimitReader) + mode/owner-inspected from THAT SAME OPEN
//     FD (zero read/stat TOCTOU).
//   - Mode/owner planning uses that single fstat snapshot plus ONE
//     resolveFRRGroup() call (#16046) — never a second path-based os.Stat.
//   - Temp staging uses openat(dirfd, tmpName,
//     O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) with fsatomic's
//     TempPrefix naming (#17293), writes data, applies fchown BEFORE fchmod
//     (keeping 0600 until ownership is set, even on S_ISGID dirs) + fsync on
//     the open temp FD, verifies via fstatat(AT_SYMLINK_NOFOLLOW) WHILE the
//     temp FD is still open (preventing inode recycling) that tmpName still
//     matches (Dev, Ino, S_IFREG, Nlink == 1) and that base was not swapped to
//     a symlink/non-regular/hardlinked file, closes tmpFile, publishes via
//     renameat(dirfd, tmpName, dirfd, base) (which NEVER follows a symlink at
//     base even under a sub-microsecond race), and calls fsync(dirfd) for crash
//     durability (#1894/#5185).
package frr

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/fsatomic"
	"golang.org/x/sys/unix"
)

// maxFRRConfBytes caps frr.conf reads to defend root xpfd against sparse-file
// OOM DoS planted by uid frr in /etc/frr (#19532).
const maxFRRConfBytes int64 = 64 << 20

// Test seams for deterministic TOCTOU race and size-bound coverage (#19532).
// Production code must never mutate these; they are process-global and NOT
// safe under t.Parallel.
var (
	frrConfBeforePublishHook19532 func(dir, base, tmpName string)
	frrConfBeforeRenameHook19532  func(dir, base, tmpName string)
	frrConfDirFsyncHook19916      func(dir, base string) error
	frrConfMaxReadBytes19532      = maxFRRConfBytes
)

// splitFRRConfPath19532 validates path and splits it into its parent directory
// and bare entry filename. Trailing slashes and dot components are rejected so
// every openat/fstatat/renameat call operates strictly on one entry in dirfd.
func splitFRRConfPath19532(path string) (dir, base string, err error) {
	if path == "" || strings.HasSuffix(path, "/") || strings.HasSuffix(path, string(filepath.Separator)) {
		return "", "", fmt.Errorf("invalid frr.conf path %q", path)
	}
	dir = filepath.Dir(path)
	base = filepath.Base(path)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, '/') {
		return "", "", fmt.Errorf("invalid frr.conf filename in path %q", path)
	}
	return dir, base, nil
}

// openFRRConfDir19532 opens dir as a real directory without following a
// final-component symlink.
func openFRRConfDir19532(dir string) (int, error) {
	fd, err := openNoEINTR19532(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	return fd, nil
}

// readFRRConfAt19532 opens base inside dirfd without following symlinks
// (O_NOFOLLOW) and without blocking on a FIFO (O_NONBLOCK), verifies via fstat
// on the open descriptor that it is a non-hardlinked regular file within the
// read size bound, and returns both its bytes and its Stat_t metadata from
// that single open FD.
//
// If base does not exist (ENOENT), it returns existed=false, err=nil.
func readFRRConfAt19532(dirfd int, fullPath, base string) ([]byte, unix.Stat_t, bool, error) {
	fd, err := openatNoEINTR19532(dirfd, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, unix.Stat_t{}, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			target := readlinkat19532(dirfd, base)
			return nil, unix.Stat_t{}, false, fmt.Errorf(
				"frr.conf is a symlink; refusing to open through it: %s -> %s: %w",
				fullPath, target, &os.PathError{Op: "open", Path: fullPath, Err: syscall.ELOOP},
			)
		}
		return nil, unix.Stat_t{}, false, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}

	var st unix.Stat_t
	if err := fstatNoEINTR19532(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, false, &os.PathError{Op: "fstat", Path: fullPath, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, false, &fsatomic.NotRegularFileError{
			Path: fullPath,
			Mode: statModeToFileMode19532(st.Mode),
		}
	}
	if st.Nlink > 1 {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, false, fmt.Errorf(
			"frr.conf %s has %d hardlinks; refusing to read hardlinked file",
			fullPath, st.Nlink,
		)
	}
	maxBytes := frrConfMaxReadBytes19532
	if st.Size > maxBytes {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, false, fmt.Errorf(
			"frr.conf %s size %d exceeds maximum %d bytes",
			fullPath, st.Size, maxBytes,
		)
	}

	f := os.NewFile(uintptr(fd), fullPath)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, unix.Stat_t{}, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, unix.Stat_t{}, false, fmt.Errorf(
			"frr.conf %s grew past maximum %d bytes during read",
			fullPath, maxBytes,
		)
	}
	return data, st, true, nil
}

// readFRRConfNoFollow19532 reads an existing regular frr.conf without following
// symlinks at either the parent directory or the filename, and without blocking
// on a planted FIFO. Absent directories or files return an *os.PathError
// wrapping syscall.ENOENT so callers checking os.IsNotExist behave identically.
func readFRRConfNoFollow19532(path string) ([]byte, error) {
	dir, base, err := splitFRRConfPath19532(path)
	if err != nil {
		return nil, err
	}
	dirfd, err := openFRRConfDir19532(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)

	data, _, existed, err := readFRRConfAt19532(dirfd, path, base)
	if err != nil {
		return nil, err
	}
	if !existed {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
	}
	return data, nil
}

// statFRRConfNoFollowAt19532 lstats base inside dirfd, refusing symlinks,
// non-regular files, and hardlinked files. Absent entries return existed=false,
// err=nil.
func statFRRConfNoFollowAt19532(dirfd int, fullPath, base string) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	err := fstatatNoEINTR19532(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return unix.Stat_t{}, false, nil
		}
		return unix.Stat_t{}, false, &os.PathError{Op: "lstat", Path: fullPath, Err: err}
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		target := readlinkat19532(dirfd, base)
		return unix.Stat_t{}, false, fmt.Errorf(
			"frr.conf is a symlink; refusing to follow it: %s -> %s: %w",
			fullPath, target, &os.PathError{Op: "lstat", Path: fullPath, Err: syscall.ELOOP},
		)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return unix.Stat_t{}, false, &fsatomic.NotRegularFileError{
			Path: fullPath,
			Mode: statModeToFileMode19532(st.Mode),
		}
	}
	if st.Nlink > 1 {
		return unix.Stat_t{}, false, fmt.Errorf(
			"frr.conf %s has %d hardlinks; refusing to operate on hardlinked file",
			fullPath, st.Nlink,
		)
	}
	return st, true, nil
}

// writeFRRConfAt19532 durably replaces base inside dirfd with data using the
// exact mode/owner decided by planFRRWriteFromStat19532 (never re-statting by
// path and never following symlinks).
//
// Durability (#1894 / #5185): temp file is fsynced before renameat; dirfd is
// fsynced after renameat, wrapping a post-rename dir fsync failure in
// *fsatomic.PostRenameSyncError.
func writeFRRConfAt19532(dirfd int, dir, base, fullPath string, data []byte, plan frrWritePlan) error {
	mode := plan.writePerm
	var owner *frrWriteOwner
	if plan.preserve {
		mode = plan.preservedMode
		owner = plan.preservedOwner
	}
	if plan.owner != nil {
		owner = plan.owner
	}

	var (
		tmpFD   int
		tmpName string
	)
	const maxTmpAttempts = 8
	for attempt := 0; attempt < maxTmpAttempts; attempt++ {
		var suffix [8]byte
		if _, err := io.ReadFull(cryptorand.Reader, suffix[:]); err != nil {
			return fmt.Errorf("generate temp suffix: %w", err)
		}
		candidate := fsatomic.TempPrefix(base) + hex.EncodeToString(suffix[:])
		fd, oerr := openatNoEINTR19532(
			dirfd,
			candidate,
			unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,
			0o600,
		)
		if oerr == nil {
			tmpFD = fd
			tmpName = candidate
			break
		}
		if errors.Is(oerr, unix.EEXIST) && attempt+1 < maxTmpAttempts {
			continue
		}
		return fmt.Errorf("create temp file in %s: %w", dir, &os.PathError{
			Op:   "open",
			Path: filepath.Join(dir, candidate),
			Err:  oerr,
		})
	}

	tmpFullPath := filepath.Join(dir, tmpName)
	cleanup := true
	defer func() {
		if cleanup {
			_ = unlinkatNoEINTR19532(dirfd, tmpName, 0)
		}
	}()

	tmpFile := os.NewFile(uintptr(tmpFD), tmpFullPath)
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			_ = tmpFile.Close()
		}
	}()

	var tmpSt unix.Stat_t
	n, err := tmpFile.Write(data)
	if err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if n != len(data) {
		return fmt.Errorf("write temp file: short write (%d of %d bytes with nil error) — "+
			"refusing to install a truncated file", n, len(data))
	}
	// Ownership BEFORE mode: keep the temp file 0600 until ownership is set
	// (avoids exposing group-read under an S_ISGID directory before fchown).
	if err := fstatNoEINTR19532(int(tmpFile.Fd()), &tmpSt); err != nil {
		return fmt.Errorf("stat temp file: %w", &os.PathError{Op: "fstat", Path: tmpFullPath, Err: err})
	}
	if owner != nil && (int(tmpSt.Uid) != owner.uid || int(tmpSt.Gid) != owner.gid) {
		if err := tmpFile.Chown(owner.uid, owner.gid); err != nil {
			return fmt.Errorf("chown temp file to %d:%d: %w", owner.uid, owner.gid, err)
		}
	}
	if err := tmpFile.Chmod(mode); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}

	if hook := frrConfBeforePublishHook19532; hook != nil {
		hook(dir, base, tmpName)
	}

	// Verify our staged temp entry in dirfd WHILE tmpFile is still open so the
	// kernel cannot free and recycle tmpSt.Ino if uid frr unlinked tmpName.
	// Also require Nlink == 1 so an attacker-planted hardlink alias is refused.
	var curTmpSt unix.Stat_t
	if err := fstatatNoEINTR19532(dirfd, tmpName, &curTmpSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			cleanup = false
		}
		return fmt.Errorf("verify temp file %s before publish: %w", tmpFullPath, &os.PathError{
			Op:   "lstat",
			Path: tmpFullPath,
			Err:  err,
		})
	}
	if curTmpSt.Mode&unix.S_IFMT != unix.S_IFREG || curTmpSt.Dev != tmpSt.Dev || curTmpSt.Ino != tmpSt.Ino || curTmpSt.Nlink != 1 {
		// Do not unlink an attacker-replaced or hardlinked entry on error.
		cleanup = false
		return fmt.Errorf("temp file %s was replaced before publish; refusing to rename", tmpFullPath)
	}

	// Pre-rename check on base: catch a symlink, hardlink, or non-regular file
	// planted between read and publish so we fail loudly and leave it untouched.
	// Even if a race swaps base after this check, renameat below replaces the
	// link entry itself and NEVER follows it or touches its target.
	if _, _, err := statFRRConfNoFollowAt19532(dirfd, fullPath, base); err != nil {
		return fmt.Errorf("frr.conf changed before publish: %w", err)
	}

	tmpClosed = true
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if hook := frrConfBeforeRenameHook19532; hook != nil {
		hook(dir, base, tmpName)
	}

	if err := renameatNoEINTR19532(dirfd, tmpName, dirfd, base); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpFullPath, fullPath, &os.LinkError{
			Op:  "rename",
			Old: tmpFullPath,
			New: fullPath,
			Err: err,
		})
	}
	cleanup = false

	var syncErr error
	if hook := frrConfDirFsyncHook19916; hook != nil {
		syncErr = hook(dir, base)
	} else {
		syncErr = fsyncNoEINTR19532(dirfd)
	}
	if syncErr != nil {
		return &fsatomic.PostRenameSyncError{
			Path: fullPath,
			Err:  &os.PathError{Op: "fsync", Path: dir, Err: syncErr},
		}
	}
	return nil
}

// frrWritePlan is the SINGLE mode/owner decision for one frr.conf write
// (#16046 folds 1+2, #19532 descriptor-bound). planFRRWriteFromStat19532 makes
// it from ONE fstat snapshot (captured on the O_NOFOLLOW open FD) and ONE
// resolveFRRGroup result, both carried in the plan — the mode and owner arms
// can never disagree mid-write, and the writer never re-stats by path.
type frrWritePlan struct {
	// writePerm is the caller's capped/grant-adjusted mode.
	writePerm os.FileMode
	// preserve marks plans that keep an existing file's capped mode and
	// ownership (carried in preservedMode/preservedOwner from the same fstat).
	preserve bool
	// preservedMode and preservedOwner carry the exact fstat-derived mode
	// (existing & perm) and owner for preserve plans so writeFRRConfAt19532
	// never performs a second path-based stat.
	preservedMode  os.FileMode
	preservedOwner *frrWriteOwner
	// owner, when non-nil, is installed explicitly via fchown on the temp FD.
	owner *frrWriteOwner
}

type frrWriteOwner struct{ uid, gid int }

// planFRRWriteFromStat19532 decides mode+owner for one write from a single
// prior Stat_t snapshot (nil when creating a fresh file) + one group
// resolution. perm is the caller's request (0640 at both call sites).
//
// Decision table (st = prior regular inode's mode/uid/gid):
//
//   - Fresh (st == nil): writePerm=perm, explicit owner (0, frr-gid) when the
//     group resolves and is installable (root:frr, group-readable from first
//     install); else plain perm (root:root — harmless, no FRR installed to
//     read it). Always subset of perm.
//   - Existing, mode subset of perm (nothing to tighten): pure preserve —
//     operator mode+ownership untouched, even if already unreadable to the
//     service (0600 root:root was already so; not this write's regression to
//     fix or worsen).
//   - Existing, wider than perm, group unresolved: ERROR. Publishing new
//     content at the floored (world-readable) mode was the original #16046
//     failure (fold-2 claim 2); tightening without a known service group could
//     strand the reader. Fail closed, old inode untouched, retry when
//     resolution recovers.
//   - Existing, wider, group resolved, final gid == service gid and capped
//     mode keeps group-read: pure preserve (capped to existing & perm).
//   - Existing, wider, group resolved, otherwise (gid must migrate, and/or
//     capped mode lacks group-read — e.g. 0604, whose only service access was
//     other-read): explicit plan — gid is PINNED to the service gid (uid
//     preserved) and group-read is GRANTED if the capped mode lacks it.
//     Granting 0040 is the one deliberate exception to strict bitwise
//     preservation: without it the capped file drops the service reader
//     (fold-2 claim 3); the result is still subset of perm (0640 has the
//     group-read bit), never wider than the caller asked.
func planFRRWriteFromStat19532(path string, st *unix.Stat_t, perm os.FileMode) (frrWritePlan, error) {
	// ONE resolution for the whole write.
	frrGID, groupOK := resolveFRRGroup()
	installable := false
	if groupOK {
		installable = os.Geteuid() == 0 || gidInstallable(frrGID)
	}
	if st == nil {
		// Fresh create. Pin the service group only when it differs from what
		// the temp inode already carries (process egid): pinning (0, egid) on
		// a non-root process would attempt a uid-changing fchown and fail
		// EPERM. Root (production) always pins (0, frr-gid).
		plan := frrWritePlan{writePerm: perm}
		if groupOK && installable && (os.Geteuid() == 0 || frrGID != os.Getegid()) {
			// uid 0: root owns/writes; the frr group needs only the
			// group-read bit of 0640 (daemons load at startup).
			plan.owner = &frrWriteOwner{uid: 0, gid: frrGID}
		}
		return plan, nil
	}
	existing := os.FileMode(st.Mode & 0o777)
	existingOwner := &frrWriteOwner{uid: int(st.Uid), gid: int(st.Gid)}
	if existing&^perm == 0 {
		return frrWritePlan{
			writePerm:      perm,
			preserve:       true,
			preservedMode:  existing & perm,
			preservedOwner: existingOwner,
		}, nil
	}
	// Tightening required from here.
	if groupOK && int(st.Gid) == frrGID {
		capped := existing & perm
		if capped&0o040 != 0 {
			return frrWritePlan{
				writePerm:      perm,
				preserve:       true,
				preservedMode:  capped,
				preservedOwner: existingOwner,
			}, nil
		}
		return frrWritePlan{writePerm: capped | 0o040, owner: &frrWriteOwner{uid: int(st.Uid), gid: frrGID}}, nil
	}
	if !groupOK || !installable {
		return frrWritePlan{}, fmt.Errorf("frr.conf %s: mode %04o is wider than %04o but the %s group cannot be resolved and installed; refusing to publish new content world-readable or tighten into a service-unreadable file - resolve the group (run as root with FRR installed) and retry (#16046)", path, existing, perm, frrGroupName)
	}
	// Migrate: service gid, operator uid, group-read granted if lost.
	capped := existing & perm
	if capped&0o040 == 0 {
		capped |= 0o040
	}
	return frrWritePlan{writePerm: capped, owner: &frrWriteOwner{uid: int(st.Uid), gid: frrGID}}, nil
}

// gidInstallable reports whether this process may chgrp a file to gid:
// root, own egid, or a supplementary group.
func gidInstallable(gid int) bool {
	if gid == os.Getegid() {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}

// frrGroupName is the unprivileged group the FRR daemons run under (Debian/
// Ubuntu appliance base: the `frr` package creates user+group `frr`, and
// /etc/frr/frr.conf ships mode 0640 owned frr:frr). frr.conf must be readable
// by this group.
const frrGroupName = "frr"

// resolveFRRGroup resolves the frr group's numeric gid, and ok=false when no
// fresh-file chown should be attempted. It is a package var so a test can
// inject a deterministic gid (or an absent group) without depending on the
// host's /etc/group. Production uses the real OS group database. The frr.conf
// write path is the config-apply path (not hot), so resolving per write rather
// than caching keeps the seam trivially test-injectable at negligible cost.
//
// It returns ok=false when the process is not root: only root can chown a
// fresh frr.conf to root:frr, so a non-root xpf (unit tests, dev hosts) must
// not attempt the chown (fchown would surface the EPERM and fail the write).
// Production xpfd runs as root, so this gate is a no-op there — and it keeps
// the frr suite deterministic and portable regardless of whether the test host
// happens to have an `frr` group.
var resolveFRRGroup = func() (gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	g, err := user.LookupGroup(frrGroupName)
	if err != nil {
		return 0, false
	}
	gi, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false
	}
	return gi, true
}

func readlinkat19532(dirfd int, name string) string {
	buf := make([]byte, 256)
	for {
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "<unreadable link target>"
		}
		if n < len(buf) || len(buf) >= 64*1024 {
			return string(buf[:n])
		}
		buf = make([]byte, len(buf)*2)
	}
}

func statModeToFileMode19532(raw uint32) os.FileMode {
	fm := os.FileMode(raw & 0o777)
	switch raw & unix.S_IFMT {
	case unix.S_IFBLK:
		fm |= os.ModeDevice
	case unix.S_IFCHR:
		fm |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFDIR:
		fm |= os.ModeDir
	case unix.S_IFIFO:
		fm |= os.ModeNamedPipe
	case unix.S_IFLNK:
		fm |= os.ModeSymlink
	case unix.S_IFSOCK:
		fm |= os.ModeSocket
	}
	if raw&unix.S_ISGID != 0 {
		fm |= os.ModeSetgid
	}
	if raw&unix.S_ISUID != 0 {
		fm |= os.ModeSetuid
	}
	if raw&unix.S_ISVTX != 0 {
		fm |= os.ModeSticky
	}
	return fm
}

func openNoEINTR19532(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func openatNoEINTR19532(dirfd int, path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, path, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func fstatNoEINTR19532(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if err != unix.EINTR {
			return err
		}
	}
}

func fstatatNoEINTR19532(dirfd int, path string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirfd, path, st, flags)
		if err != unix.EINTR {
			return err
		}
	}
}

func renameatNoEINTR19532(olddirfd int, oldpath string, newdirfd int, newpath string) error {
	for {
		err := unix.Renameat(olddirfd, oldpath, newdirfd, newpath)
		if err != unix.EINTR {
			return err
		}
	}
}

func unlinkatNoEINTR19532(dirfd int, path string, flags int) error {
	for {
		err := unix.Unlinkat(dirfd, path, flags)
		if err != unix.EINTR {
			return err
		}
	}
}

func fsyncNoEINTR19532(fd int) error {
	for {
		err := unix.Fsync(fd)
		if err != unix.EINTR {
			return err
		}
	}
}
