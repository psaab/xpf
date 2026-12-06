package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/psaab/xpf/pkg/fsatomic"
)

// errSSHPathSymlink is returned whenever any component of a login user's
// homeDir/.ssh/authorized_keys path is a symlink (#14970, #19533).
var errSSHPathSymlink = errors.New("refusing to operate on a login user's .ssh path through a symlink (#14970)")

// allowTmpHomeDir is a test-only seam (false in production) that permits
// custom passwd home directories under /tmp/ when a test stages homes inside
// t.TempDir() on hosts whose os.TempDir() is /tmp. Production always rejects
// /tmp and /tmp/* as login home directories (#19533).
var allowTmpHomeDir = false

// homeDirOwnerStat returns the (uid, gid, euid, ok) tuple used to verify
// ownership and traversability of a pre-existing login home directory. It is
// a package var only so unit tests running inside a single-UID user namespace
// can simulate an existing home owned by another non-root UID (#19533).
var homeDirOwnerStat = defaultHomeDirOwnerStat

func defaultHomeDirOwnerStat(fi os.FileInfo) (stUID, stGID uint32, euid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, false
	}
	return st.Uid, st.Gid, os.Geteuid(), true
}

// relocateHomeDirForTest maps a standard "/home/<rel>" passwd home under
// homeBaseDir when a test has overridden homeBaseDir away from "/home".
// In production (homeBaseDir == "/home") this is an exact identity no-op,
// and custom passwd homes outside "/home/" (e.g. "/srv/ops-home") are
// returned unchanged (#19533).
func relocateHomeDirForTest(homeDir string) string {
	const defaultHomeBase = "/home"
	if homeBaseDir == defaultHomeBase {
		return homeDir
	}
	if strings.HasPrefix(homeDir, defaultHomeBase+"/") {
		rel := strings.TrimPrefix(homeDir, defaultHomeBase+"/")
		return filepath.Join(homeBaseDir, rel)
	}
	return homeDir
}

// validateLoginHomeDir validates a non-root login user's /etc/passwd home
// directory (pw_dir) before xpf creates, chowns, writes, or removes paths
// inside it (#19533). Empty, control-character, relative, traversal (".."),
// root ("/"), virtual/sentinel ("/nonexistent", "/dev/*", "/proc/*", "/sys/*"),
// shared/system roots and subpaths, and "/root" for non-root accounts are
// rejected fail-closed.
func validateLoginHomeDir(name, rawHomeDir string) (string, error) {
	if rawHomeDir == "" {
		return "", fmt.Errorf("passwd home directory for %q is empty", name)
	}
	for _, r := range rawHomeDir {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("passwd home directory for %q contains control character", name)
		}
	}
	if !filepath.IsAbs(rawHomeDir) {
		return "", fmt.Errorf("passwd home directory %q for %q must be an absolute path", rawHomeDir, name)
	}
	for _, part := range strings.Split(rawHomeDir, "/") {
		if part == ".." {
			return "", fmt.Errorf("passwd home directory %q for %q must not contain traversal segments", rawHomeDir, name)
		}
	}
	clean := filepath.Clean(rawHomeDir)
	switch clean {
	case "/", "/home", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64",
		"/boot", "/var", "/var/empty", "/var/run", "/var/tmp", "/srv",
		"/opt", "/tmp", "/run", "/nonexistent", "/dev", "/proc", "/sys":
		return "", fmt.Errorf("passwd home directory %q for %q is an unsafe/reserved system path", clean, name)
	}
	if name != "root" && (clean == "/root" || strings.HasPrefix(clean, "/root/")) {
		return "", fmt.Errorf("passwd home directory %q for non-root user %q points inside /root", clean, name)
	}
	for _, pfx := range []string{
		"/etc/", "/bin/", "/sbin/", "/usr/", "/lib/", "/lib64/", "/boot/",
		"/run/", "/var/run/", "/var/empty/", "/var/tmp/",
		"/dev/", "/proc/", "/sys/", "/nonexistent/",
	} {
		if strings.HasPrefix(clean, pfx) {
			return "", fmt.Errorf("passwd home directory %q for %q is under disallowed prefix %q", clean, name, pfx)
		}
	}
	if !allowTmpHomeDir && strings.HasPrefix(clean, "/tmp/") {
		return "", fmt.Errorf("passwd home directory %q for %q is under disallowed prefix \"/tmp/\"", clean, name)
	}
	return relocateHomeDirForTest(clean), nil
}

// fallbackAuthorizedKeysPath returns the legacy homeBaseDir/<name>/.ssh/authorized_keys
// path used only by non-error test helpers when passwd has not been staged.
// Production apply/revoke paths resolve pw_dir from /etc/passwd and fail closed.
func fallbackAuthorizedKeysPath(name string) string {
	base := filepath.Base(filepath.Clean(name))
	switch base {
	case ".", "..", string(filepath.Separator):
		base = "_invalid-name"
	}
	return filepath.Join(homeBaseDir, base, ".ssh", "authorized_keys")
}

// managedAuthorizedKeysPath returns the xpf-managed authorized_keys file for
// name, preferring the account's validated /etc/passwd home directory (pw_dir,
// #19533) and falling back to homeBaseDir/<name> only if passwd cannot be
// consulted (e.g. a test helper staging paths before writing passwd).
// Production apply and revocation paths resolve pw_dir via
// lookupPasswdAccountErr + validateLoginHomeDir directly and fail closed on
// invalid or missing entries.
func managedAuthorizedKeysPath(name string) string {
	if acct, found, err := lookupPasswdAccountErr(name); err == nil && found {
		if homeDir, herr := validateLoginHomeDir(name, acct.homeDir); herr == nil {
			return filepath.Join(homeDir, ".ssh", "authorized_keys")
		}
	}
	return fallbackAuthorizedKeysPath(name)
}

// checkPathComponentsNotSymlink walks every existing path component from "/"
// down through path with os.Lstat, refusing any symlinked component (with
// errSSHPathSymlink) and any non-directory ancestor (#14970, #19533). Walking
// from "/" closes intermediate ancestor symlink traversal above homeDir (e.g.
// /srv/ops/home where /srv/ops -> /victim) that a leaf-only Lstat misses.
// Missing components are not a refusal; any other Lstat error fails closed.
func checkPathComponentsNotSymlink(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("ssh path %q must be absolute", path)
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("lstat %s: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(cur)
			return fmt.Errorf("%s is a symlink to %s: %w", cur, target, errSSHPathSymlink)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return fmt.Errorf("path component %s is not a directory", cur)
		}
	}
	return nil
}

// ensureSSHDirSafeForWrite gates the authorized_keys WRITE path: no ancestor
// above homeDir, nor homeDir, nor .ssh, nor an existing authorized_keys inside
// it may be a symlink (#14970, #19533). Checked before Mkdir/Chown/WriteFile
// and again immediately before the durable write.
func ensureSSHDirSafeForWrite(sshDir string) error {
	return checkPathComponentsNotSymlink(filepath.Join(sshDir, "authorized_keys"))
}

// ensureParentDirsDurable0755 creates missing parent directories above homeDir
// level-by-level, refusing any symlinked or non-directory ancestor, fencing
// each mkdir with checkHostAuthSeam14969, explicitly chmodding each newly
// created parent level to 0755 (defeating xpfd.service's UMask=0027 so sshd
// can traverse the parent under temporarily_use_uid(pw)), and fsyncing every
// newly created level plus the deepest pre-existing ancestor (#19533).
func ensureParentDirsDurable0755(parentDir string) error {
	clean := filepath.Clean(parentDir)
	if clean == "/" || clean == "" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	lastExisting := "/"
	var created []string
	for _, part := range parts {
		if part == "" {
			continue
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				target, _ := os.Readlink(next)
				return fmt.Errorf("%s is a symlink to %s: %w", next, target, errSSHPathSymlink)
			}
			if !fi.IsDir() {
				return fmt.Errorf("ancestor %s is not a directory", next)
			}
			cur = next
			if len(created) == 0 {
				lastExisting = next
			}
			continue
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("lstat %s: %w", next, err)
		}
		if err := checkHostAuthSeam14969(); err != nil {
			return err
		}
		if err := os.Mkdir(next, 0o755); err != nil {
			if !os.IsExist(err) {
				return err
			}
			fi2, lerr := os.Lstat(next)
			if lerr != nil {
				return fmt.Errorf("lstat %s: %w", next, lerr)
			}
			if fi2.Mode()&os.ModeSymlink != 0 {
				target, _ := os.Readlink(next)
				return fmt.Errorf("%s is a symlink to %s: %w", next, target, errSSHPathSymlink)
			}
			if !fi2.IsDir() {
				return fmt.Errorf("ancestor %s is not a directory", next)
			}
			cur = next
			if len(created) == 0 {
				lastExisting = next
			}
			continue
		}
		// Explicitly chmod newly created parent levels to 0755 so UMask=0027
		// cannot strip o+rx and lock out non-root login users under sshd.
		if err := os.Chmod(next, 0o755); err != nil {
			return fmt.Errorf("chmod %s: %w", next, err)
		}
		created = append(created, next)
		cur = next
	}
	if len(created) == 0 {
		return nil
	}
	for _, c := range created {
		if err := fsatomic.SyncDir(c); err != nil {
			return err
		}
	}
	return fsatomic.SyncDir(lastExisting)
}

// validateExistingHomeOwnerStat checks OpenSSH StrictModes ownership and
// traversability invariants for a pre-existing home directory (#19533). When
// euid != 0 (unprivileged non-root unit tests), ownership UID comparisons are
// skipped (matching defaultValidateSudoersFile); when running as root, a home
// owned by another non-root UID or a root-owned home untraversable by
// (uid, gid) (such as a pre-#19533 root:root 0700 dir) fails closed.
func validateExistingHomeOwnerStat(name, homeDir string, stUID, stGID uint32, perm os.FileMode, uid, gid, euid int) error {
	if euid != 0 {
		return nil
	}
	if stUID == uint32(uid) {
		if perm&0o100 == 0 {
			return fmt.Errorf("home dir %s for %s (mode %04o) is not traversable by owner uid %d", homeDir, name, perm, uid)
		}
		return nil
	}
	if stUID != 0 {
		return fmt.Errorf("home dir %s for %s is owned by uid %d (expected uid %d or root)", homeDir, name, stUID, uid)
	}
	traversable := (perm&0o001 != 0) || (stGID == uint32(gid) && perm&0o010 != 0)
	if !traversable {
		return fmt.Errorf("root-owned home dir %s for %s (mode %04o) is not traversable by uid %d/gid %d", homeDir, name, perm, uid, gid)
	}
	return nil
}

func validateExistingHomeDir(name, homeDir string, fi os.FileInfo, uid, gid int) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(homeDir)
		return fmt.Errorf("refuse symlinked home dir for %s: %s is a symlink to %s: %w", name, homeDir, target, errSSHPathSymlink)
	}
	if !fi.IsDir() {
		return fmt.Errorf("home dir for %s is not a directory: %s", name, homeDir)
	}
	perm := fi.Mode().Perm()
	if perm&0o022 != 0 {
		return fmt.Errorf("home dir %s for %s has unsafe mode %04o (group/world-writable)", homeDir, name, perm)
	}
	if stUID, stGID, euid, ok := homeDirOwnerStat(fi); ok {
		return validateExistingHomeOwnerStat(name, homeDir, stUID, stGID, perm, uid, gid, euid)
	}
	return nil
}

// ensureLoginHomeDir verifies that homeDir is a safe, traversable real
// directory when it already exists, or creates and chowns it exclusively to
// (uid, gid) when absent (#19533).
//
// When homeDir already exists, xpf never re-owns it; instead it fails closed
// if homeDir is a symlink, non-directory, group/world-writable, owned by a
// different non-root user, or root-owned and untraversable by (uid, gid) (e.g.
// a pre-#19533 root:root 0700 dir). When homeDir is absent, missing parents
// are created 0755 (immune to UMask=0027), homeDir itself is created with
// atomic os.Mkdir(0700) behind the #14969 fence, re-verified not to be a
// symlink, chowned to (uid, gid), and durably synced.
func ensureLoginHomeDir(name, homeDir string, uid, gid int) error {
	if err := checkPathComponentsNotSymlink(homeDir); err != nil {
		return fmt.Errorf("refuse symlinked home path for %s: %w", name, err)
	}
	if fi, err := os.Lstat(homeDir); err == nil {
		return validateExistingHomeDir(name, homeDir, fi, uid, gid)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat home dir for %s: %w", name, err)
	}

	parentDir := filepath.Dir(homeDir)
	if parentDir != "" && parentDir != "/" {
		if err := ensureParentDirsDurable0755(parentDir); err != nil {
			return fmt.Errorf("create home parent dir for %s: %w", name, err)
		}
	}
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		if os.IsExist(err) {
			if err := checkPathComponentsNotSymlink(homeDir); err != nil {
				return fmt.Errorf("refuse symlinked home path for %s: %w", name, err)
			}
			fi, lerr := os.Lstat(homeDir)
			if lerr != nil {
				return fmt.Errorf("stat home dir for %s: %w", name, lerr)
			}
			return validateExistingHomeDir(name, homeDir, fi, uid, gid)
		}
		return fmt.Errorf("create home dir for %s: %w", name, err)
	}
	if err := os.Chmod(homeDir, 0o700); err != nil {
		_ = guardedRemove14969(homeDir)
		return fmt.Errorf("chmod home dir for %s: %w", name, err)
	}
	if err := checkPathComponentsNotSymlink(homeDir); err != nil {
		_ = guardedRemove14969(homeDir)
		return fmt.Errorf("refuse symlinked home path for %s: %w", name, err)
	}
	if err := checkHostAuthSeam14969(); err != nil {
		return err
	}
	if err := chownSSHDir(homeDir, uid, gid); err != nil {
		_ = guardedRemove14969(homeDir)
		return fmt.Errorf("chown home dir for %s: %w", name, err)
	}
	if err := fsatomic.SyncDir(homeDir); err != nil {
		return fmt.Errorf("sync home dir for %s: %w", name, err)
	}
	if parentDir != "" && parentDir != "/" {
		if err := fsatomic.SyncDir(parentDir); err != nil {
			return fmt.Errorf("sync home parent dir for %s: %w", name, err)
		}
	}
	return nil
}

// removeManagedAuthorizedKeysAt removes keysFile WITHOUT following a planted
// symlink at any ancestor, homeDir, .ssh, or authorized_keys (#14970, #19533):
// if any component is a symlink, the removal is refused (an error, so callers
// keep their provenance markers and retry/report) rather than unlinking the
// resolved victim file outside the user's .ssh tree. The returned error is
// the raw os.Remove error otherwise, so existing os.IsNotExist handling at
// the call sites is unchanged.
func removeManagedAuthorizedKeysAt(keysFile string) error {
	if err := checkPathComponentsNotSymlink(keysFile); err != nil {
		return err
	}
	return guardedRemove14969(keysFile)
}

// removeManagedAuthorizedKeys resolves name's validated /etc/passwd home
// directory (#19533) and removes its xpf-managed authorized_keys via
// removeManagedAuthorizedKeysAt.
func removeManagedAuthorizedKeys(name string) error {
	acct, found, err := lookupPasswdAccountErr(name)
	if err != nil {
		return err
	}
	if !found {
		return os.ErrNotExist
	}
	homeDir, err := validateLoginHomeDir(name, acct.homeDir)
	if err != nil {
		return err
	}
	return removeManagedAuthorizedKeysAt(filepath.Join(homeDir, ".ssh", "authorized_keys"))
}
