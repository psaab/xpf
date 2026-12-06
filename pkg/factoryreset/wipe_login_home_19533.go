package factoryreset

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// errWipeSSHPathSymlink and errWipeSSHPathCheck are typed sentinels returned
// by wipeCheckPathComponentsNotSymlink when an ancestor, homeDir, .ssh, or
// authorized_keys is a symlink or fails path-safety verification (#14970,
// #19533). Callers match with errors.Is rather than string inspection.
var (
	errWipeSSHPathSymlink = errors.New("refusing to remove authorized_keys through a symlink (#14970, #19533)")
	errWipeSSHPathCheck   = errors.New("refusing to remove authorized_keys: path verification failed (#19533)")
)

// allowWipeTmpHomeDir is a test-only seam (false in production) that permits
// custom passwd home directories under /tmp/ when tests stage homes inside
// t.TempDir() on hosts whose os.TempDir() is /tmp. Production always rejects
// /tmp and /tmp/* as login home directories (#19533).
var allowWipeTmpHomeDir = false

// wipePasswdAccount holds the /etc/passwd fields consumed by factory-reset
// login teardown (UID for ownership gating, homeDir/pw_dir for authorized_keys
// path resolution, #19533).
type wipePasswdAccount struct {
	uid     int
	homeDir string
}

// wipeLookupPasswdAccountErr resolves the CURRENT numeric UID and pw_dir for
// name by parsing wipePasswdPath directly (cgo-free, mirroring
// pkg/daemon.lookupPasswdAccountErr, #5493, #19533). It distinguishes the
// THREE outcomes a fail-CLOSED factory reset must tell apart (#5496):
//
//   - (acct, true,  nil): name found and its UID/GID/pw_dir fields parsed.
//   - (zero, false, nil): passwd READ OK, name genuinely ABSENT.
//   - (zero, false, err): passwd could NOT be read OR the entry FOR name is
//     truncated (< 6 fields) or has an unparseable/negative UID or GID.
func wipeLookupPasswdAccountErr(name string) (acct wipePasswdAccount, found bool, err error) {
	data, rerr := os.ReadFile(wipePasswdPath)
	if rerr != nil {
		return wipePasswdAccount{}, false, rerr
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if fields[0] != name {
			continue
		}
		if len(fields) < 6 {
			return wipePasswdAccount{}, false, fmt.Errorf("zeroize: malformed passwd entry for %q in %s (fewer than 6 fields)", name, wipePasswdPath)
		}
		u, uerr := strconv.Atoi(fields[2])
		g, gerr := strconv.Atoi(fields[3])
		if uerr != nil || gerr != nil || u < 0 || g < 0 {
			return wipePasswdAccount{}, false, fmt.Errorf("zeroize: unparseable uid/gid for %q in %s", name, wipePasswdPath)
		}
		return wipePasswdAccount{uid: u, homeDir: fields[5]}, true, nil
	}
	return wipePasswdAccount{}, false, nil
}

// wipeLookupUIDErr resolves the CURRENT numeric UID for name via
// wipeLookupPasswdAccountErr. See wipeLookupPasswdAccountErr for the
// three-state fail-closed contract (#5496).
func wipeLookupUIDErr(name string) (uid int, found bool, err error) {
	acct, found, err := wipeLookupPasswdAccountErr(name)
	if !found || err != nil {
		return 0, false, err
	}
	return acct.uid, true, nil
}

// wipeRelocateHomeDirForTest maps a standard "/home/<rel>" passwd home under
// wipeHomeBase when a test has overridden wipeHomeBase away from "/home".
// In production (wipeHomeBase == "/home") this is an exact identity no-op, and
// custom passwd homes outside "/home/" are returned unchanged (#19533).
func wipeRelocateHomeDirForTest(homeDir string) string {
	const defaultHomeBase = "/home"
	if wipeHomeBase == defaultHomeBase {
		return homeDir
	}
	if strings.HasPrefix(homeDir, defaultHomeBase+"/") {
		rel := strings.TrimPrefix(homeDir, defaultHomeBase+"/")
		return filepath.Join(wipeHomeBase, rel)
	}
	return homeDir
}

// wipeValidateLoginHomeDir validates a non-root login account's /etc/passwd
// home directory (pw_dir) before factory reset unlinks authorized_keys under
// it (#19533). Mirrors pkg/daemon.validateLoginHomeDir so wipe and apply
// enforce the exact same boundary rules.
func wipeValidateLoginHomeDir(name, rawHomeDir string) (string, error) {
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
	if !allowWipeTmpHomeDir && strings.HasPrefix(clean, "/tmp/") {
		return "", fmt.Errorf("passwd home directory %q for %q is under disallowed prefix \"/tmp/\"", clean, name)
	}
	return wipeRelocateHomeDirForTest(clean), nil
}

// wipeFallbackAuthorizedKeysPath returns the wipeHomeBase/<name>/.ssh/authorized_keys
// path used only for orphaned residue when an account is already absent from
// /etc/passwd (#19533).
func wipeFallbackAuthorizedKeysPath(name string) string {
	base := filepath.Base(filepath.Clean(name))
	switch base {
	case ".", "..", string(filepath.Separator):
		base = "_invalid-name"
	}
	return filepath.Join(wipeHomeBase, base, ".ssh", "authorized_keys")
}

// wipeCheckPathComponentsNotSymlink walks every existing component from "/"
// down through path with os.Lstat, refusing any symlinked component (with
// errWipeSSHPathSymlink) and any non-directory ancestor or unexpected lstat
// error (with errWipeSSHPathCheck).
func wipeCheckPathComponentsNotSymlink(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("%w: ssh path %q must be absolute", errWipeSSHPathCheck, path)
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
			return fmt.Errorf("%w: lstat %s: %v", errWipeSSHPathCheck, cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(cur)
			return fmt.Errorf("%s is a symlink to %s: %w", cur, target, errWipeSSHPathSymlink)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return fmt.Errorf("%w: path component %s is not a directory", errWipeSSHPathCheck, cur)
		}
	}
	return nil
}

// wipeRemoveAuthorizedKeysFile removes keysFile without traversing a symlink
// at any ancestor, homeDir, .ssh, or authorized_keys (#14970, #19533).
func wipeRemoveAuthorizedKeysFile(keysFile string) error {
	if err := wipeCheckPathComponentsNotSymlink(keysFile); err != nil {
		return err
	}
	return os.Remove(keysFile)
}
