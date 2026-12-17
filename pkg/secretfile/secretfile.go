// Package secretfile reads small external credential files from
// operator-supplied paths without letting the path itself wedge or compromise
// the daemon.
//
// Credentials named in configuration (WireGuard private/preshared keys, IPsec
// PSKs, BGP TCP-MD5 authentication keys, REST/gRPC API tokens/passwords) are
// loaded on the commit/compile path while holding configuration locks. A plain
// os.ReadFile is unsafe here:
//
//   - a symlink in the leaf OR any parent directory can be swapped (TOCTOU) or
//     redirect reads outside the intended file; Linux openat2(2) with
//     RESOLVE_NO_SYMLINKS (falling back to O_DIRECTORY|O_NOFOLLOW component
//     walk on ENOSYS) rejects symlinks across the entire path atomically;
//   - relative paths, ".." traversal segments, and /proc/* or /dev/* pseudo
//     filesystems are rejected before open(2);
//   - a named pipe (FIFO) blocks open(2) forever waiting for a writer, wedging
//     the control plane; O_NONBLOCK prevents blocking and fstat verifies S_ISREG;
//   - a character/block device (e.g. /dev/zero) would read unbounded bytes until
//     OOM; fstat rejects non-regular files and io.LimitReader bounds reads to
//     MaxSize (16 KiB);
//   - a group- or world-readable file (mode & 0o077 != 0) leaks credentials to
//     unprivileged local users; fstat enforces private permissions on the open FD.
package secretfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// MaxSize bounds a credential file to 16 KiB. Keys, PSKs, passwords, and API
// tokens are well under 1 KiB; 16 KiB accommodates PEM-encoded private keys
// while strictly capping memory allocation on the commit path.
const MaxSize = 16 << 10

// Options configures LoadBytesWithOptions. The zero value enforces strict
// defaults: absolute path without ".." or /proc|/dev prefixes, zero symlinks
// in any path component, regular file, mode & 0o077 == 0, owner check against
// current euid (or root), MaxSize (16 KiB), and non-empty trimmed content.
type Options struct {
	// MaxSize overrides the default 16 KiB maximum file size when > 0.
	MaxSize int
	// BaseDir, when non-empty, confines resolution strictly beneath BaseDir
	// using RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS (or confined component walk).
	BaseDir string
	// AllowGroupOther skips the mode & 0o077 == 0 check when true. Leave false
	// for credentials.
	AllowGroupOther bool
	// SkipOwnerCheck skips the uid ownership check when true. By default the
	// file must be owned by the current effective UID or root (uid 0).
	SkipOwnerCheck bool
	// ExpectedUID, when non-nil and SkipOwnerCheck is false, requires the file's
	// owner UID to match *ExpectedUID (or root).
	ExpectedUID *uint32
}

// Kind returns a human-readable filesystem object type name for a raw stat mode
// (syscall.Stat_t.Mode).
func Kind(mode uint32) string {
	switch mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		return "regular file"
	case syscall.S_IFDIR:
		return "directory"
	case syscall.S_IFLNK:
		return "symbolic link"
	case syscall.S_IFIFO:
		return "named pipe (FIFO)"
	case syscall.S_IFCHR:
		return "character device"
	case syscall.S_IFBLK:
		return "block device"
	case syscall.S_IFSOCK:
		return "socket"
	default:
		return "special file"
	}
}

// ZeroBytes overwrites every byte of b with zero to reduce secret residency in
// memory.
func ZeroBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// ZeroString clears a string pointer reference. Note that Go strings are
// immutable, so callers handling sensitive bytes should prefer LoadBytes and
// defer ZeroBytes(buf) whenever possible.
func ZeroString(s *string) {
	if s != nil {
		*s = ""
	}
}

// Load reads a credential file at path using hardened defaults (absolute path,
// no traversal, no /proc|/dev, RESOLVE_NO_SYMLINKS, O_NONBLOCK, fstat S_ISREG,
// mode & 0o077 == 0, owner check, <= 16 KiB) and returns its contents with
// trailing CR/LF newlines removed.
func Load(path string) (string, error) {
	return LoadNamed("secret-file", path)
}

// LoadNamed is like Load but prefixes error messages with what (e.g.
// "private-key-file", "pre-shared-key-file").
func LoadNamed(what, path string) (string, error) {
	buf, err := LoadBytesWithOptions(what, path, Options{})
	if err != nil {
		return "", err
	}
	secret := string(buf)
	ZeroBytes(buf)
	return secret, nil
}

// LoadBytes reads a credential file at path using hardened defaults and returns
// the secret bytes with trailing CR/LF newlines removed. Callers should call
// ZeroBytes on the returned slice once finished.
func LoadBytes(path string) ([]byte, error) {
	return LoadBytesWithOptions("secret-file", path, Options{})
}

func validateSecretPath(what, path string, allowDir bool) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s: empty path", what)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return "", fmt.Errorf("%s: path contains NUL byte", what)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s %q: path must be absolute", what, path)
	}
	if !allowDir && strings.HasSuffix(path, "/") {
		return "", fmt.Errorf("%s %q: path must name a regular file, not a directory", what, path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%s %q: path must not contain '..' traversal segments", what, path)
		}
	}
	clean := filepath.Clean(path)
	if clean == "/proc" || strings.HasPrefix(clean, "/proc/") || clean == "/dev" || strings.HasPrefix(clean, "/dev/") {
		return "", fmt.Errorf("%s %q: /proc and /dev paths are forbidden", what, path)
	}
	if !allowDir && clean == "/" {
		return "", fmt.Errorf("%s %q: path must name a regular file", what, path)
	}
	return clean, nil
}

// openFileNoSymlinks opens cleanPath without traversing any symbolic link in
// any parent directory or the final component, optionally confined beneath
// baseDir. Uses Linux openat2(2) with RESOLVE_NO_SYMLINKS (and RESOLVE_BENEATH
// when baseDir is set) with an O_DIRECTORY|O_NOFOLLOW component walk fallback
// on kernels returning ENOSYS.
func openFileNoSymlinks(what, cleanPath, baseDir string) (int, error) {
	if baseDir != "" {
		baseClean, err := validateSecretPath(what+" base-dir", baseDir, true)
		if err != nil {
			return -1, err
		}
		var rel string
		if baseClean == "/" {
			rel = strings.TrimPrefix(cleanPath, "/")
		} else {
			prefix := baseClean + "/"
			if !strings.HasPrefix(cleanPath, prefix) {
				return -1, fmt.Errorf("%s %q escapes base directory %q", what, cleanPath, baseClean)
			}
			rel = strings.TrimPrefix(cleanPath, prefix)
		}
		if rel == "" {
			return -1, fmt.Errorf("%s %q escapes base directory %q", what, cleanPath, baseClean)
		}
		baseFD, err := openDirNoSymlinks(baseClean)
		if err != nil {
			return -1, mapOpenError(what, cleanPath, baseClean, err)
		}
		defer unix.Close(baseFD)

		how := &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
		}
		fd, err := unix.Openat2(baseFD, rel, how)
		if err != nil && errors.Is(err, unix.ENOSYS) {
			fd, err = walkOpenRelative(baseFD, rel)
		}
		if err != nil {
			return -1, mapOpenError(what, cleanPath, baseClean, err)
		}
		return fd, nil
	}

	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, cleanPath, how)
	if err != nil && errors.Is(err, unix.ENOSYS) {
		rootFD, rerr := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if rerr != nil {
			return -1, fmt.Errorf("%s %q: %w", what, cleanPath, rerr)
		}
		defer unix.Close(rootFD)
		fd, err = walkOpenRelative(rootFD, strings.TrimPrefix(cleanPath, "/"))
	}
	if err != nil {
		return -1, mapOpenError(what, cleanPath, "", err)
	}
	return fd, nil
}

func openDirNoSymlinks(dirPath string) (int, error) {
	if dirPath == "/" {
		return unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	how := &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dirPath, how)
	if err != nil && errors.Is(err, unix.ENOSYS) {
		rootFD, rerr := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if rerr != nil {
			return -1, rerr
		}
		cur := rootFD
		parts := strings.Split(strings.TrimPrefix(dirPath, "/"), "/")
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			next, nerr := unix.Openat(cur, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			_ = unix.Close(cur)
			if nerr != nil {
				return -1, nerr
			}
			cur = next
		}
		return cur, nil
	}
	return fd, err
}

func walkOpenRelative(startFD int, rel string) (int, error) {
	parts := strings.Split(rel, "/")
	if len(parts) == 0 {
		return -1, unix.EINVAL
	}
	cur := startFD
	closeCur := false
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if closeCur {
				_ = unix.Close(cur)
			}
			return -1, unix.EXDEV
		}
		next, err := unix.Openat(cur, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if closeCur {
			_ = unix.Close(cur)
		}
		if err != nil {
			return -1, err
		}
		cur = next
		closeCur = true
	}
	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		if closeCur {
			_ = unix.Close(cur)
		}
		return -1, unix.EXDEV
	}
	fd, err := unix.Openat(cur, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if closeCur {
		_ = unix.Close(cur)
	}
	return fd, err
}

func mapOpenError(what, path, baseDir string, err error) error {
	if errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("%s %q traverses a symbolic link (symlinks are forbidden)", what, path)
	}
	if errors.Is(err, unix.EXDEV) && baseDir != "" {
		return fmt.Errorf("%s %q escapes base directory %q", what, path, baseDir)
	}
	return fmt.Errorf("%s %q: %w", what, path, err)
}

// LoadBytesWithOptions reads a credential file at path under the supplied
// Options. Every filesystem check (regular file, permissions, owner, size) is
// performed via fstat(2) on the already-open descriptor to eliminate TOCTOU
// symlink/path swap races.
// fstatFD is a test seam wrapping syscall.Fstat so ownership-mismatch tests
// can exercise the real LoadBytesWithOptions path even inside a single-UID
// user namespace (unshare -Urn) where chown to a non-root UID returns EINVAL
// (#20921).
var fstatFD = syscall.Fstat

func LoadBytesWithOptions(what, path string, opt Options) ([]byte, error) {
	if what == "" {
		what = "secret-file"
	}
	cleanPath, err := validateSecretPath(what, path, false)
	if err != nil {
		return nil, err
	}
	maxSize := opt.MaxSize
	if maxSize <= 0 {
		maxSize = MaxSize
	}

	fd, err := openFileNoSymlinks(what, cleanPath, opt.BaseDir)
	if err != nil {
		return nil, err
	}

	// Perform all metadata checks on the open FD (TOCTOU-safe).
	var st syscall.Stat_t
	if err := fstatFD(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("%s %q: fstat: %w", what, path, err)
	}

	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("%s %q is a %s, not a regular file", what, path, Kind(st.Mode))
	}

	if !opt.SkipOwnerCheck {
		if err := checkFileOwner(what, path, st.Uid, uint32(os.Geteuid()), opt.ExpectedUID); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
	}

	if !opt.AllowGroupOther {
		perm := st.Mode & 0o777
		if perm&0o077 != 0 {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("%s %q has insecure permissions %04o (group/world access forbidden; chmod 0600)", what, path, perm)
		}
	}

	if st.Size > int64(maxSize) {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("%s %q is %d bytes, exceeding the %d-byte limit", what, path, st.Size, maxSize)
	}

	f := os.NewFile(uintptr(fd), cleanPath)
	defer f.Close()

	buf, err := io.ReadAll(io.LimitReader(f, int64(maxSize)+1))
	if err != nil {
		ZeroBytes(buf)
		return nil, fmt.Errorf("%s %q: read: %w", what, path, err)
	}
	if len(buf) > maxSize {
		ZeroBytes(buf)
		return nil, fmt.Errorf("%s %q exceeds the %d-byte limit", what, path, maxSize)
	}

	trimmed := bytes.TrimRight(buf, "\r\n")
	if len(trimmed) == 0 {
		ZeroBytes(buf)
		return nil, fmt.Errorf("%s %q is empty", what, path)
	}

	// Copy trimmed slice into an exact-sized slice and zero the original buffer
	// so trailing newline bytes and excess capacity don't linger.
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	ZeroBytes(buf)
	return out, nil
}

// checkFileOwner validates that a secret file owned by fileUID is allowed
// for the effective caller euid and optional explicit ExpectedUID (#20921).
// Root ownership (uid 0) is always permitted so system-managed secrets remain
// readable by unprivileged daemons.
func checkFileOwner(what, path string, fileUID, euid uint32, expectedUID *uint32) error {
	want := euid
	if expectedUID != nil {
		want = *expectedUID
	}
	if fileUID != want && fileUID != 0 {
		return fmt.Errorf("%s %q is owned by uid %d (expected uid %d or 0)", what, path, fileUID, want)
	}
	return nil
}
