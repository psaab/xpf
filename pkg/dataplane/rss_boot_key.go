package dataplane

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/psaab/xpf/pkg/fsatomic"
	"golang.org/x/sys/unix"
)

// One RSS hash key per BOOT, not per xpfd process (#19072).
//
// #11057 replaced a fleet-wide hardcoded Toeplitz key, which let a remote
// attacker precompute tuple-to-queue placement and aim a flood at one worker,
// with a CSPRNG key. Its acceptance asked for a key "randomized per box/boot";
// the implementation drew a new key in every xpfd process, so every restart,
// deploy and upgrade moved every flow to a different worker. That was never a
// security requirement: a restart is not a designed rotation, and the key is
// just as unpredictable when it is kept for the boot.
//
// The key is still drawn from the CSPRNG. It is kept in rssBootKeyPath, on
// /run (tmpfs, emptied at every boot), next to the boot_id it was drawn for,
// so a later xpfd process in the same boot reuses it and the first process of
// a new boot draws a fresh one. It is NOT derived from boot_id: boot_id is
// readable by every local user and travels in journal metadata (_BOOT_ID), so
// an unkeyed derivation would be predictable, and a keyed one would need a
// long-lived secret at rest. A boot-scoped random key needs neither.
//
// Trade-off, accepted: placement knowledge an attacker infers through a side
// channel now lasts until the next reboot instead of the next xpfd restart.
//
// Only one xpfd runs at a time (the #15085 singleton lock), so the file has a
// single writer; a plain atomic replace is enough.

// rssBootKeyPath is where this boot's key lives. A var so tests (and the
// package TestMain) point it at a temporary directory; production never
// reassigns it.
var rssBootKeyPath = "/run/xpf/rss-hash-key"

// rssBootIDPath is the kernel's per-boot UUID.
var rssBootIDPath = "/proc/sys/kernel/random/boot_id"

// rssBootKeyRootDir is the starting directory for the top-down O_NOFOLLOW walk
// that validates every ancestor up to the boot-key parent directory. Production
// always walks from "/"; tests redirect it to their temp root because
// unprivileged userns runners map "/" to overflowuid 65534 and root runners
// place TMPDIR under a runner-owned /work lane directory.
var rssBootKeyRootDir = "/"

const (
	rssBootKeyFileVersion = "v1"
	rssBootKeyDirMode     = 0o750
)

// errUntrustedRSSBootKeyDir marks a refusal caused by an untrusted or invalid
// parent directory (symlink, foreign owner, group/world-writable mode,
// swappable ancestor, or invalid filename). Callers fall back to a fresh
// per-process key without reading from or writing to the untrusted directory.
var errUntrustedRSSBootKeyDir = errors.New("RSS boot-key directory is not trusted")

// rssBootKeyFstatDir inspects an opened parent directory fd. A package var
// (defaulting to fstatNoEINTR) so unit tests can exercise foreign-owned parent
// refusals on both unprivileged and root legs without skipping; production
// never mutates it.
var rssBootKeyFstatDir = fstatNoEINTR

// rssBootKeyFstatFile inspects an opened key-file fd. A package var
// (defaulting to fstatNoEINTR) so unit tests in a 1-UID user namespace (where
// kernel chown to a foreign uid returns EINVAL) can exercise the foreign-owner
// file refusal without skipping; production never mutates it.
var rssBootKeyFstatFile = fstatNoEINTR

func openNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func openatNoEINTR(dirfd int, path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, path, flags, mode)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func fstatNoEINTR(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if err != unix.EINTR {
			return err
		}
	}
}

func mkdiratNoEINTR(dirfd int, path string, mode uint32) error {
	for {
		err := unix.Mkdirat(dirfd, path, mode)
		if err != unix.EINTR {
			return err
		}
	}
}

func renameatNoEINTR(olddirfd int, oldpath string, newdirfd int, newpath string) error {
	for {
		err := unix.Renameat(olddirfd, oldpath, newdirfd, newpath)
		if err != unix.EINTR {
			return err
		}
	}
}

func unlinkatNoEINTR(dirfd int, path string, flags int) error {
	for {
		err := unix.Unlinkat(dirfd, path, flags)
		if err != unix.EINTR {
			return err
		}
	}
}

func fsyncNoEINTR(fd int) error {
	for {
		err := unix.Fsync(fd)
		if err != unix.EINTR {
			return err
		}
	}
}

func splitRSSBootKeyPath(path string) (parentDir, base string, err error) {
	if path == "" || !filepath.IsAbs(path) || strings.HasSuffix(path, "/") || strings.ContainsRune(path, 0) {
		return "", "", fmt.Errorf("%w: invalid RSS boot-key path %q", errUntrustedRSSBootKeyDir, path)
	}
	// Reject raw "." or ".." segments BEFORE filepath.Clean can collapse them
	// (e.g. "/run/link/../xpf/rss-hash-key" must never silently normalize away
	// an untrusted symlink segment).
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return "", "", fmt.Errorf("%w: invalid path segment %q in %q", errUntrustedRSSBootKeyDir, seg, path)
		}
	}
	clean := filepath.Clean(path)
	parentDir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == "/" || strings.ContainsRune(base, '/') {
		return "", "", fmt.Errorf("%w: invalid RSS boot-key filename %q in %q", errUntrustedRSSBootKeyDir, base, path)
	}
	return parentDir, base, nil
}

// rssBootKeyDirTrustError judges the opened parent directory's fstat metadata.
// Split from the syscall shell so every arm is directly unit-testable on any
// machine (matching socket_trust_9003.go). The immediate parent must be a
// directory owned by root or this process's euid, and must not be group- or
// world-writable (mode & 0o022 == 0).
func rssBootKeyDirTrustError(dir string, st *unix.Stat_t, selfUID uint32) error {
	if st == nil {
		return fmt.Errorf("%w: %s: missing stat metadata", errUntrustedRSSBootKeyDir, dir)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %s is not a directory (mode %#o)", errUntrustedRSSBootKeyDir, dir, st.Mode)
	}
	if st.Uid != 0 && st.Uid != selfUID {
		return fmt.Errorf("%w: %s is owned by uid %d, want root (0) or uid %d",
			errUntrustedRSSBootKeyDir, dir, st.Uid, selfUID)
	}
	if perm := st.Mode & 0o7777; perm&0o022 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, must not be group- or world-writable",
			errUntrustedRSSBootKeyDir, dir, perm)
	}
	return nil
}

// rssBootKeyAncestorTrustError refuses a swappable or attacker-owned ancestor
// directory. On POSIX/Linux, a directory's owner can rename or unlink children
// even under 0755 or sticky 1777, so every ancestor must be a directory owned
// by root or this process's euid, and must not be world-writable without the
// sticky bit or group-writable without the sticky bit for an untrusted group.
func rssBootKeyAncestorTrustError(ancestor string, st *unix.Stat_t, selfUID, selfGID uint32) error {
	if st == nil {
		return fmt.Errorf("%w: ancestor %s: missing stat metadata", errUntrustedRSSBootKeyDir, ancestor)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: ancestor %s is not a directory (mode %#o)", errUntrustedRSSBootKeyDir, ancestor, st.Mode)
	}
	if st.Uid != 0 && st.Uid != selfUID {
		return fmt.Errorf("%w: ancestor %s is owned by uid %d, want root (0) or uid %d",
			errUntrustedRSSBootKeyDir, ancestor, st.Uid, selfUID)
	}
	if st.Mode&unix.S_IWOTH != 0 && st.Mode&unix.S_ISVTX == 0 {
		return fmt.Errorf("%w: ancestor %s has mode %04o (world-writable without sticky bit)",
			errUntrustedRSSBootKeyDir, ancestor, st.Mode&0o7777)
	}
	if st.Mode&unix.S_IWGRP != 0 && st.Mode&unix.S_ISVTX == 0 && st.Gid != 0 && st.Gid != selfGID {
		return fmt.Errorf("%w: ancestor %s has mode %04o and group %d (group-writable without sticky bit)",
			errUntrustedRSSBootKeyDir, ancestor, st.Mode&0o7777, st.Gid)
	}
	return nil
}

func rssBootKeyWalkComponents(parentDir string) (rootDir string, components []string, err error) {
	rootDir = filepath.Clean(rssBootKeyRootDir)
	if !filepath.IsAbs(rootDir) {
		return "", nil, fmt.Errorf("%w: invalid trust root %q", errUntrustedRSSBootKeyDir, rootDir)
	}
	cleanParent := filepath.Clean(parentDir)
	if cleanParent == rootDir {
		return rootDir, nil, nil
	}
	prefix := rootDir
	if prefix != "/" {
		prefix += "/"
	}
	if !strings.HasPrefix(cleanParent, prefix) {
		return "", nil, fmt.Errorf("%w: %s is outside trust root %s", errUntrustedRSSBootKeyDir, cleanParent, rootDir)
	}
	rel := strings.TrimPrefix(cleanParent, prefix)
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", nil, fmt.Errorf("%w: invalid directory component %q in %s", errUntrustedRSSBootKeyDir, p, parentDir)
		}
	}
	return rootDir, parts, nil
}

// openTrustedRSSBootKeyDirWalk walks top-down from rssBootKeyRootDir ("/" in
// production) to parentDir one component at a time using
// openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC), fstat-validating every
// opened ancestor (S_IFDIR, root/self owner, non-swappable mode) and the final
// parent directory (S_IFDIR, root/self owner, mode & 0o022 == 0).
//
// When create is true, missing components are created with mkdirat(0750) and
// immediately opened with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and fstat-validated
// before descending. Existing symlinks, non-directories, or untrusted
// components at any depth fail immediately without creating directories.
func openTrustedRSSBootKeyDirWalk(parentDir string, create bool) (int, error) {
	rootDir, components, err := rssBootKeyWalkComponents(parentDir)
	if err != nil {
		return -1, err
	}

	curFD, err := openNoEINTR(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: %s is a symlink or not a directory: %w", errUntrustedRSSBootKeyDir, rootDir, err)
		}
		return -1, fmt.Errorf("open %s: %w", rootDir, err)
	}

	selfUID := uint32(os.Geteuid())
	selfGID := uint32(os.Getegid())

	var rootSt unix.Stat_t
	if err := rssBootKeyFstatDir(curFD, &rootSt); err != nil {
		_ = unix.Close(curFD)
		return -1, fmt.Errorf("fstat %s: %w", rootDir, err)
	}
	if len(components) == 0 {
		if err := rssBootKeyDirTrustError(rootDir, &rootSt, selfUID); err != nil {
			_ = unix.Close(curFD)
			return -1, err
		}
		return curFD, nil
	}
	if err := rssBootKeyAncestorTrustError(rootDir, &rootSt, selfUID, selfGID); err != nil {
		_ = unix.Close(curFD)
		return -1, err
	}

	curPath := rootDir
	for i, comp := range components {
		curPath = filepath.Join(curPath, comp)
		isFinal := i == len(components)-1

		nextFD, oerr := openatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil && create && errors.Is(oerr, unix.ENOENT) {
			if merr := mkdiratNoEINTR(curFD, comp, rssBootKeyDirMode); merr != nil && !errors.Is(merr, unix.EEXIST) {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("mkdir %s: %w", curPath, merr)
			}
			nextFD, oerr = openatNoEINTR(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		_ = unix.Close(curFD)
		if oerr != nil {
			if errors.Is(oerr, unix.ELOOP) || errors.Is(oerr, unix.ENOTDIR) {
				return -1, fmt.Errorf("%w: %s is a symlink or not a directory: %w", errUntrustedRSSBootKeyDir, curPath, oerr)
			}
			return -1, fmt.Errorf("open %s: %w", curPath, oerr)
		}
		curFD = nextFD

		var st unix.Stat_t
		if err := rssBootKeyFstatDir(curFD, &st); err != nil {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("fstat %s: %w", curPath, err)
		}
		if isFinal {
			if err := rssBootKeyDirTrustError(curPath, &st, selfUID); err != nil {
				_ = unix.Close(curFD)
				return -1, err
			}
		} else {
			if err := rssBootKeyAncestorTrustError(curPath, &st, selfUID, selfGID); err != nil {
				_ = unix.Close(curFD)
				return -1, err
			}
		}
	}
	return curFD, nil
}

func openTrustedRSSBootKeyDir(parentDir string) (int, error) {
	return openTrustedRSSBootKeyDirWalk(parentDir, false)
}

func ensureTrustedRSSBootKeyDir(parentDir string) (int, error) {
	return openTrustedRSSBootKeyDirWalk(parentDir, true)
}

// readRSSBootID returns the kernel boot_id as a lowercase dashed UUID.
func readRSSBootID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return "", err
	}
	id := strings.ToLower(strings.TrimSpace(string(raw)))
	if !validRSSBootID(id) {
		return "", fmt.Errorf("boot_id %q is not a dashed UUID", id)
	}
	return id, nil
}

func validRSSBootID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// readRSSBootKeyFile returns the key stored for bootID. It opens and verifies
// the parent directory once (O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, root/self
// owned, no group/world write, non-swappable ancestors; #19095), then opens
// the base filename relative to that dirfd (O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
// and verifies regular file, mode 0600 (no group/other bits), owner, and
// exact one-record format on the opened file descriptor (#19072 review R1).
func readRSSBootKeyFile(path, bootID string) ([rssHashKeySize]byte, error) {
	var key [rssHashKeySize]byte
	parentDir, base, err := splitRSSBootKeyPath(path)
	if err != nil {
		return key, err
	}
	dirfd, err := openTrustedRSSBootKeyDir(parentDir)
	if err != nil {
		return key, err
	}
	defer unix.Close(dirfd)

	fd, err := openatNoEINTR(dirfd, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return key, fmt.Errorf("open %s: %w", path, err)
	}
	var st unix.Stat_t
	if err := rssBootKeyFstatFile(fd, &st); err != nil {
		_ = unix.Close(fd)
		return key, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return key, fmt.Errorf("%s is not a regular file (mode %#o)", path, st.Mode)
	}
	if perm := st.Mode & 0o777; perm&0o077 != 0 {
		_ = unix.Close(fd)
		return key, fmt.Errorf("%s has mode %#o, want no group or other access", path, perm)
	}
	if st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return key, fmt.Errorf("%s is not owned by uid %d", path, os.Geteuid())
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(rssBootKeyFileMax+1)))
	if err != nil {
		return key, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 || fields[0] != rssBootKeyFileVersion {
		return key, fmt.Errorf("%s: unrecognized format", path)
	}
	// Exactly one record and nothing else: a valid line followed by padding
	// or trailing bytes is not a file this code wrote.
	if string(raw) != fmt.Sprintf("%s %s %s\n", fields[0], fields[1], fields[2]) {
		return key, fmt.Errorf("%s: unrecognized format", path)
	}
	if fields[1] != bootID {
		return key, errRSSBootKeyOtherBoot
	}
	decoded, err := hex.DecodeString(fields[2])
	if err != nil || len(decoded) != rssHashKeySize {
		return key, fmt.Errorf("%s: key is not %d hex bytes", path, rssHashKeySize)
	}
	copy(key[:], decoded)
	return key, nil
}

// rssBootKeyFileMax is the length of the one record the file may hold:
// "v1 " + a 36-byte boot_id + " " + 80 hex digits + "\n".
const rssBootKeyFileMax = len(rssBootKeyFileVersion) + 1 + 36 + 1 + 2*rssHashKeySize + 1

var errRSSBootKeyOtherBoot = errors.New("key belongs to another boot")

// writeRSSBootKeyFile atomically publishes the boot RSS key inside the
// validated parent directory fd (#19095). Temp creation, fchmod(0600), fsync,
// renameat, error cleanup unlinkat, and parent dir fsync all run relative to
// the verified dirfd using only base filenames so a hostile or symlinked parent
// cannot redirect writes or renames.
func writeRSSBootKeyFile(path, bootID string, key [rssHashKeySize]byte) error {
	parentDir, base, err := splitRSSBootKeyPath(path)
	if err != nil {
		return err
	}
	dirfd, err := ensureTrustedRSSBootKeyDir(parentDir)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)

	data := []byte(fmt.Sprintf("%s %s %s\n", rssBootKeyFileVersion, bootID, hex.EncodeToString(key[:])))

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
		fd, oerr := openatNoEINTR(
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
		return fmt.Errorf("create temp file in %s: %w", parentDir, oerr)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = unlinkatNoEINTR(dirfd, tmpName, 0)
		}
	}()

	tmpFile := os.NewFile(uintptr(tmpFD), tmpName)
	writeErr := func() error {
		n, err := tmpFile.Write(data)
		if err != nil {
			return fmt.Errorf("write temp file: %w", err)
		}
		if n != len(data) {
			return fmt.Errorf("write temp file: short write (%d of %d bytes)", n, len(data))
		}
		if err := tmpFile.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod temp file: %w", err)
		}
		if err := tmpFile.Sync(); err != nil {
			return fmt.Errorf("sync temp file: %w", err)
		}
		return nil
	}()
	closeErr := tmpFile.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("close temp file: %w", closeErr)
	}

	if err := renameatNoEINTR(dirfd, tmpName, dirfd, base); err != nil {
		return fmt.Errorf("rename %s -> %s in %s: %w", tmpName, base, parentDir, err)
	}
	cleanup = false

	if err := fsyncNoEINTR(dirfd); err != nil {
		return fmt.Errorf("sync dir %s: %w", parentDir, err)
	}
	return nil
}

// loadOrCreateBootRSSKey returns this boot's key: the stored one when it
// belongs to the current boot_id, otherwise a fresh key from random, stored
// for the rest of the boot. When boot_id cannot be read or the key cannot be
// stored, it returns a fresh key for this process only — the pre-#19072
// behaviour, never a weaker key. Key material is never logged.
func loadOrCreateBootRSSKey(keyPath, bootIDPath string, random io.Reader) ([rssHashKeySize]byte, error) {
	bootID, err := readRSSBootID(bootIDPath)
	if err != nil {
		slog.Warn("RSS hash key: boot_id unreadable; using a key for this process only",
			"path", bootIDPath, "err", err)
		return readRSSHashKey(random)
	}
	key, err := readRSSBootKeyFile(keyPath, bootID)
	if err == nil {
		slog.Info("RSS hash key: reusing this boot's key", "path", keyPath)
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errRSSBootKeyOtherBoot) {
		slog.Warn("RSS hash key: ignoring the stored key", "path", keyPath, "err", err)
	}
	key, err = readRSSHashKey(random)
	if err != nil {
		return key, err
	}
	if werr := writeRSSBootKeyFile(keyPath, bootID, key); werr != nil {
		slog.Warn("RSS hash key: could not store this boot's key; the next xpfd start draws another",
			"path", keyPath, "err", werr)
		return key, nil
	}
	slog.Info("RSS hash key: drew a new key for this boot", "path", keyPath)
	return key, nil
}
