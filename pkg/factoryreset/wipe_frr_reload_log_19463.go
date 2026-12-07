package factoryreset

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"

	"github.com/psaab/xpf/pkg/configstore"
	"golang.org/x/sys/unix"
)

const (
	// wipeFRRReloadLogBase is the upstream default basename of FRR's
	// frr-reload.py logfile (/var/log/frr/frr-reload.log). Pre-#19463 xpfd
	// invoked frr-reload.py at default INFO level without --logfile, writing
	// cleartext BGP/OSPF/IS-IS/RIP auth secrets into this file on every reload
	// and key rotation. Even after #19463 stops new writes (--logfile /dev/null
	// --log-level error --rundir <0700-tmp>), legacy files and logrotate
	// generations may remain on disk and must be erased on factory reset.
	wipeFRRReloadLogBase = "frr-reload.log"

	// wipeFRRLogSubdir is the FRR log subdirectory name beneath wipeVarLogDir.
	wipeFRRLogSubdir = "frr"
)

// wipeSyncDirFD is the descriptor-bound directory-fsync seam for
// wipeRemoveFRRReloadLogs (#19463). Production syncs the exact open dirfd via
// f.Sync() without re-resolving any path component; tests may override it to
// assert durability barriers or inject fsync failures (restoring via t.Cleanup).
var wipeSyncDirFD = func(_ string, f *os.File) error {
	return f.Sync()
}

// wipeFRRLogDir returns the FRR log directory derived from wipeVarLogDir
// (/var/log/frr in production; automatically relocated under the test root
// whenever wipeVarLogDir is redirected).
func wipeFRRLogDir() string {
	return filepath.Join(wipeVarLogDir, wipeFRRLogSubdir)
}

// wipeRemoveFRRReloadLogs erases legacy /var/log/frr/frr-reload.log and its
// recognized rotated generations (#19463) without touching other FRR daemon
// logs (frr.log, bgpd.log, ospfd.log, zebra.log, ...) and without ever
// following symlinks at either varLogDir or varLogDir/frr or any matching log
// entry.
//
// Security invariant: on Debian/Ubuntu, /var/log/frr is owned by unprivileged
// uid frr (frr:adm 0755). Root zeroize opens varLogDir with
// O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, opens "frr" via
// openat(parentFD, "frr", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC),
// and inspects/unlinks/fsyncs matching entries strictly relative to dirfd:
//
//   - Absent varLogDir or absent varLogDir/frr (ENOENT): clean no-op (no fsync).
//   - Symlinked (live or dangling) varLogDir, symlinked varLogDir/frr, or
//     symlinked frr-reload.log*: refused as *configstore.FactoryResetSymlinkError
//     (left untouched, never followed) because legacy frr-reload.py opened
//     --logfile without O_NOFOLLOW and may have routed secrets to the target.
//   - Non-directory varLogDir or varLogDir/frr (regular file, FIFO, ...):
//     refused fail-closed via fail without blocking.
//   - Non-regular entry at frr-reload.log* (directory, FIFO, device, socket):
//     refused fail-closed via fail without unlinking.
//   - Hardlinked regular file (nlink > 1): attested into hardlinks (surfacing
//     *configstore.FactoryResetHardlinkError) and left UN-UNLINKED so retry
//     attempts remain fail-closed until the operator removes all aliases
//     (matching #10769 wipeRemovePath and #17171 EraseFileForReset), while
//     nlink == 1 siblings are still unlinked.
func wipeRemoveFRRReloadLogs(
	varLogDir string,
	fail func(error),
	skipped *[]configstore.SymlinkedTarget,
	hardlinks *[]configstore.HardlinkedPath,
) {
	parentFD, err := openDirNoFollow19463(varLogDir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			if sk, isLink := configstore.SymlinkTarget(varLogDir); isLink {
				slog.Warn("zeroize: /var/log is a symlink; NOT erasing legacy frr-reload logs",
					"path", sk.Path, "target", sk.Target)
				*skipped = append(*skipped, sk)
				return
			}
		}
		fail(&os.PathError{Op: "open", Path: varLogDir, Err: err})
		return
	}
	defer unix.Close(parentFD)

	frrDir := filepath.Join(varLogDir, wipeFRRLogSubdir)
	dirfd, err := openatDirNoFollow19463(parentFD, wipeFRRLogSubdir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			var subSt unix.Stat_t
			if ferr := fstatatNoEINTR19463(parentFD, wipeFRRLogSubdir, &subSt, unix.AT_SYMLINK_NOFOLLOW); ferr == nil && subSt.Mode&unix.S_IFMT == unix.S_IFLNK {
				target := readlinkat19463(parentFD, wipeFRRLogSubdir)
				slog.Warn("zeroize: FRR log directory is a symlink; NOT erasing legacy frr-reload logs",
					"path", frrDir, "target", target)
				*skipped = append(*skipped, configstore.SymlinkedTarget{Path: frrDir, Target: target})
				return
			}
		}
		fail(&os.PathError{Op: "open", Path: frrDir, Err: err})
		return
	}
	dirFile := os.NewFile(uintptr(dirfd), frrDir)
	defer dirFile.Close()

	entries, readErr := dirFile.ReadDir(-1)
	if readErr != nil {
		fail(readErr)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	for _, e := range entries {
		name := e.Name()
		if !wipeIsLogGeneration(name, wipeFRRReloadLogBase) {
			continue
		}
		fullPath := filepath.Join(frrDir, name)
		var st unix.Stat_t
		if err := fstatatNoEINTR19463(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			fail(&os.PathError{Op: "lstat", Path: fullPath, Err: err})
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			target := readlinkat19463(dirfd, name)
			slog.Warn("zeroize: legacy frr-reload log is a symlink; NOT erasing it",
				"path", fullPath, "target", target)
			*skipped = append(*skipped, configstore.SymlinkedTarget{Path: fullPath, Target: target})
			continue
		case unix.S_IFREG:
			if st.Nlink > 1 {
				// Refuse BEFORE unlinking (#10769/#17171): unlinking would
				// destroy the nlink>1 evidence and let a retry report clean
				// while the sibling alias still holds cleartext routing keys.
				*hardlinks = append(*hardlinks, configstore.HardlinkedPath{
					Path:  fullPath,
					Nlink: uint64(st.Nlink),
					Dev:   uint64(st.Dev),
					Ino:   uint64(st.Ino),
				})
				continue
			}
			if err := unlinkatNoEINTR19463(dirfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				fail(&os.PathError{Op: "remove", Path: fullPath, Err: err})
			}
		default:
			fail(fmt.Errorf("zeroize: refusing to erase non-regular legacy frr-reload log %s", fullPath))
		}
	}
	// Single descriptor-bound durability barrier on the exact opened directory.
	if err := wipeSyncDirFD(frrDir, dirFile); err != nil {
		fail(err)
	}
}

// wipeFRRReloadLogsInDir runs wipeRemoveFRRReloadLogs against varLogDir and
// packages its typed symlink/hardlink/IO outcomes in the same precedence order
// as wipeFirewallLogs.
func wipeFRRReloadLogsInDir(varLogDir string) error {
	var firstErr error
	fail := func(err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	var skipped []configstore.SymlinkedTarget
	var hardlinks []configstore.HardlinkedPath
	wipeRemoveFRRReloadLogs(varLogDir, fail, &skipped, &hardlinks)
	var result []error
	if len(skipped) > 0 {
		result = append(result, &configstore.FactoryResetSymlinkError{Skipped: skipped})
	}
	if len(hardlinks) > 0 {
		result = append(result, &configstore.FactoryResetHardlinkError{Paths: hardlinks})
	}
	if firstErr != nil {
		result = append(result, firstErr)
	}
	switch len(result) {
	case 0:
		return nil
	case 1:
		return result[0]
	default:
		return errors.Join(result...)
	}
}

// wipeClearVarLogDir is the appliance-only `/var/log` clear leg (#19463).
// Unlike generic wipeClearDir (whose wipeRemovePath calls os.RemoveAll on
// subdirectories and would silently unlink a symlinked
// /var/log/frr/frr-reload.log -> /var/lib/exfil with nil error before
// wipeFirewallLogs ever runs), it guards /var/log/frr via
// wipeFRRReloadLogsInDir FIRST. If /var/log/frr has any symlink, hardlink,
// non-regular entry, or I/O failure, the typed refusal is surfaced and the
// "frr" entry is skipped from os.RemoveAll so retry attempts remain
// fail-closed while every other /var/log entry is still cleared and synced.
func wipeClearVarLogDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("zeroize: inspect directory %s: %w", dir, err)
	}
	if !info.IsDir() {
		if sk, isLink := configstore.SymlinkTarget(dir); isLink {
			slog.Warn("zeroize: /var/log is a symlink; NOT clearing logs through it",
				"path", sk.Path, "target", sk.Target)
			return errors.Join(
				&configstore.FactoryResetSymlinkError{Skipped: []configstore.SymlinkedTarget{sk}},
				fmt.Errorf("zeroize: refusing to clear non-directory %s", dir),
			)
		}
		return fmt.Errorf("zeroize: refusing to clear non-directory %s", dir)
	}

	var errs []error
	skipFRR := false
	if frrErr := wipeFRRReloadLogsInDir(dir); frrErr != nil {
		errs = append(errs, frrErr)
		skipFRR = true
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		errs = append(errs, fmt.Errorf("zeroize: read directory %s: %w", dir, err))
		return errors.Join(errs...)
	}
	for _, entry := range entries {
		if skipFRR && entry.Name() == wipeFRRLogSubdir {
			continue
		}
		if err := wipeRemovePath(filepath.Join(dir, entry.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	if err := wipeSyncDir(dir); err != nil {
		errs = append(errs, fmt.Errorf("zeroize: sync directory %s: %w", dir, err))
	}
	return errors.Join(errs...)
}

func openDirNoFollow19463(dir string) (int, error) {
	for {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func openatDirNoFollow19463(dirfd int, name string) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

func fstatatNoEINTR19463(dirfd int, name string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirfd, name, st, flags)
		if err != unix.EINTR {
			return err
		}
	}
}

func unlinkatNoEINTR19463(dirfd int, name string, flags int) error {
	for {
		err := unix.Unlinkat(dirfd, name, flags)
		if err != unix.EINTR {
			return err
		}
	}
}

func readlinkat19463(dirfd int, name string) string {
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
