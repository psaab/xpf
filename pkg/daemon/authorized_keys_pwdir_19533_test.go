package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// stagePasswdHomeEnv19533 configures hermetic passwd/shadow/marker/home seams
// with a caller-specified raw pw_dir in /etc/passwd so #19533 tests can pin
// custom non-/home homes, missing home creation/ownership, unsafe pw_dir
// refusal, and symlinked homeDir/ancestor refusal.
func stagePasswdHomeEnv19533(t *testing.T, name string, uid, gid int, rawHomeDir string, permitTmp bool) (root string) {
	t.Helper()
	root = t.TempDir()

	passwd := filepath.Join(root, "passwd")
	passwdContent := fmt.Sprintf(
		"root:x:0:0:root:/root:/bin/bash\n%s:x:%d:%d:,,,:%s:/bin/bash\n",
		name, uid, gid, rawHomeDir)
	if err := os.WriteFile(passwd, []byte(passwdContent), 0o600); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(root, "shadow")
	shadowContent := fmt.Sprintf("root:*:19000:0:99999:7:::\n%s:!:19000:0:99999:7:::\n", name)
	if err := os.WriteFile(shadow, []byte(shadowContent), 0o600); err != nil {
		t.Fatal(err)
	}

	origShadow, origPasswd, origMarker, origHome := shadowPath, passwdPath, provisionedUsersDir, homeBaseDir
	origAllowTmp := allowTmpHomeDir
	shadowPath = shadow
	passwdPath = passwd
	provisionedUsersDir = filepath.Join(root, "provisioned-users")
	homeBaseDir = filepath.Join(root, "home")
	allowTmpHomeDir = permitTmp
	t.Cleanup(func() {
		shadowPath, passwdPath, provisionedUsersDir, homeBaseDir = origShadow, origPasswd, origMarker, origHome
		allowTmpHomeDir = origAllowTmp
	})

	origRun := runCommandTimeout
	runCommandTimeout = func(cmd string, args ...string) ([]byte, error) {
		return nil, nil // `id` succeeds: pre-existing local account
	}
	t.Cleanup(func() { runCommandTimeout = origRun })

	return root
}

// TestApplyAndRevokeCustomPasswdHomeDir19533 pins #19533: an account whose
// /etc/passwd pw_dir lives outside /home (e.g. /srv/ops-home) must have its
// authorized_keys written to AND revoked from <pw_dir>/.ssh/authorized_keys,
// never the hard-coded /home/<name>/.ssh/authorized_keys.
//
// RED-on-revert: pre-fix applySystemLogin and removeManagedAuthorizedKeys
// derive paths from homeBaseDir/<name>, so customHome/.ssh/authorized_keys is
// never created and homeBaseDir/ops is created instead.
func TestApplyAndRevokeCustomPasswdHomeDir19533(t *testing.T) {
	const (
		name = "ops"
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533custom ops@host"
	)
	uid, gid := os.Getuid(), os.Getgid()
	customRoot := t.TempDir()
	customHome := filepath.Join(customRoot, "srv", "ops-home")
	stagePasswdHomeEnv19533(t, name, uid, gid, customHome, true)

	d := &Daemon{}
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	})); err != nil {
		t.Fatalf("applySystemLogin(custom pw_dir) = %v, want nil (#19533)", err)
	}

	customKeys := filepath.Join(customHome, ".ssh", "authorized_keys")
	got, err := os.ReadFile(customKeys)
	if err != nil {
		t.Fatalf("authorized_keys not written under custom pw_dir %s: %v (#19533)", customKeys, err)
	}
	if string(got) != key+"\n" {
		t.Fatalf("authorized_keys content = %q, want %q", got, key+"\n")
	}
	if st, err := os.Stat(customKeys); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys mode = %o (err=%v), want 0600", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(filepath.Dir(customHome)); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("missing home parent dir mode = %o (err=%v), want 0755 (traversable & StrictModes-safe)", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(customHome); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("created custom home dir mode = %o (err=%v), want 0700", st.Mode().Perm(), err)
	}
	if _, err := os.Stat(filepath.Join(homeBaseDir, name)); !os.IsNotExist(err) {
		t.Fatalf("hard-coded %s was created despite custom pw_dir %s (err=%v)", filepath.Join(homeBaseDir, name), customHome, err)
	}

	// Retained user with emptied key list must revoke from customHome.
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:  name,
		Class: "super-user",
	})); err != nil {
		t.Fatalf("applySystemLogin(emptied keys) = %v, want nil", err)
	}
	if _, err := os.Stat(customKeys); !os.IsNotExist(err) {
		t.Fatalf("emptied-key revocation left %s behind (err=%v)", customKeys, err)
	}
	if _, err := os.Stat(markerPathIn(provisionedKeysDir(), name)); !os.IsNotExist(err) {
		t.Fatalf("key provenance marker survived emptied-key revocation (err=%v)", err)
	}

	// Re-apply key, then remove the user completely: deprovisionLoginUser must
	// also resolve customHome and remove authorized_keys there.
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	})); err != nil {
		t.Fatalf("re-applySystemLogin = %v, want nil", err)
	}
	if _, err := os.Stat(customKeys); err != nil {
		t.Fatalf("re-applied %s missing: %v", customKeys, err)
	}
	if err := d.reconcileAbsentLoginUsers(&config.Config{}); err != nil {
		t.Fatalf("reconcileAbsentLoginUsers = %v, want nil", err)
	}
	if _, err := os.Stat(customKeys); !os.IsNotExist(err) {
		t.Fatalf("deprovisionLoginUser left %s behind (err=%v)", customKeys, err)
	}
	if _, err := os.Stat(markerPathIn(provisionedKeysDir(), name)); !os.IsNotExist(err) {
		t.Fatalf("key provenance marker survived deprovision (err=%v)", err)
	}
}

// TestApplyMissingHomeDirCreatesAndChownsHomeAndSSHDir19533 pins the #19533
// EACCES defect: when a pre-existing account's home directory does not exist
// yet (e.g. `useradd ops` without `-m`), applySystemLogin must create homeDir
// AND chown BOTH homeDir and homeDir/.ssh to (uid, gid). When homeDir already
// exists, xpf must NOT recklessly chown the pre-existing homeDir.
//
// RED-on-revert: pre-fix MkdirAll(sshDir, 0700) creates homeDir as root:root
// 0700 and only calls chownSSHDir(sshDir, uid, gid), never chowning homeDir.
func TestApplyMissingHomeDirCreatesAndChownsHomeAndSSHDir19533(t *testing.T) {
	const (
		name = "nomkdir"
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533nomkdir nomkdir@host"
	)
	uid, gid := os.Getuid(), os.Getgid()
	stagePasswdHomeEnv19533(t, name, uid, gid, "/home/"+name, false)

	type chownCall struct {
		dir      string
		uid, gid int
	}
	var calls []chownCall
	origChown := chownSSHDir
	chownSSHDir = func(dir string, u, g int) error {
		calls = append(calls, chownCall{dir: dir, uid: u, gid: g})
		return origChown(dir, u, g)
	}
	t.Cleanup(func() { chownSSHDir = origChown })

	wantHome := filepath.Join(homeBaseDir, name)
	wantSSH := filepath.Join(wantHome, ".ssh")

	d := &Daemon{}
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	})); err != nil {
		t.Fatalf("applySystemLogin(missing home) = %v, want nil", err)
	}

	if len(calls) != 2 {
		t.Fatalf("chownSSHDir calls = %+v, want 2 calls ([homeDir, sshDir]) (#19533)", calls)
	}
	if calls[0].dir != wantHome || calls[0].uid != uid || calls[0].gid != gid {
		t.Fatalf("first chown = %+v, want {dir:%s uid:%d gid:%d}", calls[0], wantHome, uid, gid)
	}
	if calls[1].dir != wantSSH || calls[1].uid != uid || calls[1].gid != gid {
		t.Fatalf("second chown = %+v, want {dir:%s uid:%d gid:%d}", calls[1], wantSSH, uid, gid)
	}
	if st, err := os.Stat(homeBaseDir); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("homeBaseDir mode = %o (err=%v), want 0755", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(wantHome); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("homeDir mode = %o (err=%v), want 0700", st.Mode().Perm(), err)
	}

	// Control: on a second apply when homeDir ALREADY exists, xpf must NOT
	// re-chown the pre-existing homeDir — only .ssh is chowned.
	calls = nil
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	})); err != nil {
		t.Fatalf("second applySystemLogin(existing home) = %v, want nil", err)
	}
	if len(calls) != 1 || calls[0].dir != wantSSH {
		t.Fatalf("chownSSHDir calls on pre-existing home = %+v, want single call on %s", calls, wantSSH)
	}
}

// TestApplyMissingHomeParentDirChmods0755UnderUMask0027_19533 pins that
// xpfd.service's UMask=0027 cannot strip o+rx from newly created parent
// directories above homeDir (which would leave parents root:root 0750 and
// break non-root sshd traversal with EACCES).
func TestApplyMissingHomeParentDirChmods0755UnderUMask0027_19533(t *testing.T) {
	const (
		name = "umaskops"
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533umask umaskops@host"
	)
	uid, gid := os.Getuid(), os.Getgid()
	customRoot := t.TempDir()
	customHome := filepath.Join(customRoot, "srv", "team", "umaskops")
	stagePasswdHomeEnv19533(t, name, uid, gid, customHome, true)

	oldMask := syscall.Umask(0o027)
	defer syscall.Umask(oldMask)

	d := &Daemon{}
	if err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	})); err != nil {
		t.Fatalf("applySystemLogin under UMask=0027 = %v, want nil", err)
	}
	for _, parent := range []string{filepath.Join(customRoot, "srv"), filepath.Join(customRoot, "srv", "team")} {
		st, err := os.Stat(parent)
		if err != nil {
			t.Fatalf("stat %s: %v", parent, err)
		}
		if st.Mode().Perm() != 0o755 {
			t.Fatalf("created parent %s mode = %04o under UMask=0027, want 0755", parent, st.Mode().Perm())
		}
	}
	if st, err := os.Stat(customHome); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("homeDir mode = %04o (err=%v), want 0700", st.Mode().Perm(), err)
	}
}

// TestApplyMissingHomeDirChownFailureRollsBack19533 verifies fail-closed
// cleanup when chowning a newly created home directory fails: the apply
// returns an error, the empty root-owned homeDir is removed so retries do not
// mistake it for pre-existing, and the #6797 key ownership claim is rolled back.
func TestApplyMissingHomeDirChownFailureRollsBack19533(t *testing.T) {
	const (
		name = "chownfail"
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533fail chownfail@host"
	)
	uid, gid := os.Getuid(), os.Getgid()
	stagePasswdHomeEnv19533(t, name, uid, gid, "/home/"+name, false)

	wantHome := filepath.Join(homeBaseDir, name)
	origChown := chownSSHDir
	chownSSHDir = func(dir string, u, g int) error {
		if dir == wantHome {
			return errors.New("injected chown home failure")
		}
		return origChown(dir, u, g)
	}
	t.Cleanup(func() { chownSSHDir = origChown })

	d := &Daemon{}
	err := d.applySystemLogin(loginCfg(&config.LoginUser{
		Name:    name,
		Class:   "super-user",
		SSHKeys: []string{key},
	}))
	if err == nil {
		t.Fatal("applySystemLogin returned nil despite home chown failure")
	}
	if _, serr := os.Lstat(wantHome); !os.IsNotExist(serr) {
		t.Fatalf("newly created homeDir %s left behind after chown failure (lstat err=%v)", wantHome, serr)
	}
	if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), name)); !os.IsNotExist(merr) {
		t.Fatalf("key ownership marker left behind after home chown failure (stat err=%v)", merr)
	}
}

// TestApplyExistingHomeDirOwnershipAndModeValidation19533 pins fail-closed
// validation of pre-existing home directories: a root:root 0700 home (e.g.
// left by a pre-#19533 release), a home owned by a different non-root UID, a
// group/world-writable home, or a regular file at homeDir must fail closed
// without reporting green or re-owning the existing directory.
func TestApplyExistingHomeDirOwnershipAndModeValidation19533(t *testing.T) {
	const (
		name = "existing"
		key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533exist existing@host"
	)

	t.Run("root-0700-untraversable", func(t *testing.T) {
		customRoot := t.TempDir()
		homeDir := filepath.Join(customRoot, "srv", "existing")
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(homeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		stagePasswdHomeEnv19533(t, name, 1001, 1001, homeDir, true)

		origStat := homeDirOwnerStat
		homeDirOwnerStat = func(os.FileInfo) (uint32, uint32, int, bool) { return 0, 0, 0, true }
		t.Cleanup(func() { homeDirOwnerStat = origStat })

		chownCalled := false
		origChown := chownSSHDir
		chownSSHDir = func(string, int, int) error { chownCalled = true; return nil }
		t.Cleanup(func() { chownSSHDir = origChown })

		err := (&Daemon{}).applySystemLogin(loginCfg(&config.LoginUser{
			Name: name, Class: "super-user", SSHKeys: []string{key},
		}))
		if err == nil {
			t.Fatal("applySystemLogin reported green commit over root:root 0700 untraversable homeDir (#19533)")
		}
		if chownCalled {
			t.Fatal("applySystemLogin re-chowned pre-existing root:root 0700 homeDir")
		}
		if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), name)); !os.IsNotExist(merr) {
			t.Fatalf("key marker survived refused root:root 0700 homeDir (err=%v)", merr)
		}
	})

	t.Run("wrong-nonroot-owner", func(t *testing.T) {
		customRoot := t.TempDir()
		homeDir := filepath.Join(customRoot, "srv", "other")
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		stagePasswdHomeEnv19533(t, name, 1001, 1001, homeDir, true)

		origStat := homeDirOwnerStat
		homeDirOwnerStat = func(os.FileInfo) (uint32, uint32, int, bool) { return 2002, 2002, 0, true }
		t.Cleanup(func() { homeDirOwnerStat = origStat })

		err := (&Daemon{}).applySystemLogin(loginCfg(&config.LoginUser{
			Name: name, Class: "super-user", SSHKeys: []string{key},
		}))
		if err == nil {
			t.Fatal("applySystemLogin accepted homeDir owned by another non-root UID 2002")
		}
	})

	for _, mode := range []os.FileMode{0o775, 0o777, 0o770} {
		t.Run(fmt.Sprintf("writable-%04o", mode), func(t *testing.T) {
			customRoot := t.TempDir()
			homeDir := filepath.Join(customRoot, "srv", "writable")
			if err := os.MkdirAll(homeDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(homeDir, mode); err != nil {
				t.Fatal(err)
			}
			stagePasswdHomeEnv19533(t, name, os.Getuid(), os.Getgid(), homeDir, true)

			err := (&Daemon{}).applySystemLogin(loginCfg(&config.LoginUser{
				Name: name, Class: "super-user", SSHKeys: []string{key},
			}))
			if err == nil {
				t.Fatalf("applySystemLogin accepted group/world-writable homeDir mode %04o", mode)
			}
		})
	}

	t.Run("regular-file-home", func(t *testing.T) {
		customRoot := t.TempDir()
		homeFile := filepath.Join(customRoot, "srv", "notadir")
		if err := os.MkdirAll(filepath.Dir(homeFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(homeFile, []byte("regular file"), 0o600); err != nil {
			t.Fatal(err)
		}
		stagePasswdHomeEnv19533(t, name, os.Getuid(), os.Getgid(), homeFile, true)

		err := (&Daemon{}).applySystemLogin(loginCfg(&config.LoginUser{
			Name: name, Class: "super-user", SSHKeys: []string{key},
		}))
		if err == nil {
			t.Fatal("applySystemLogin accepted regular file as homeDir")
		}
		if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), name)); !os.IsNotExist(merr) {
			t.Fatalf("key marker survived regular-file homeDir refusal (err=%v)", merr)
		}
	})

	t.Run("root-0755-traversable-allowed", func(t *testing.T) {
		customRoot := t.TempDir()
		homeDir := filepath.Join(customRoot, "srv", "root755")
		if err := os.MkdirAll(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(homeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		uid, gid := os.Getuid(), os.Getgid()
		stagePasswdHomeEnv19533(t, name, uid, gid, homeDir, true)

		origStat := homeDirOwnerStat
		homeDirOwnerStat = func(os.FileInfo) (uint32, uint32, int, bool) { return 0, 0, 0, true }
		t.Cleanup(func() { homeDirOwnerStat = origStat })

		var chowned []string
		origChown := chownSSHDir
		chownSSHDir = func(dir string, u, g int) error {
			chowned = append(chowned, dir)
			return origChown(dir, u, g)
		}
		t.Cleanup(func() { chownSSHDir = origChown })

		if err := (&Daemon{}).applySystemLogin(loginCfg(&config.LoginUser{
			Name: name, Class: "super-user", SSHKeys: []string{key},
		})); err != nil {
			t.Fatalf("applySystemLogin rejected traversable root:root 0755 homeDir: %v", err)
		}
		if len(chowned) != 1 || chowned[0] != filepath.Join(homeDir, ".ssh") {
			t.Fatalf("chowned = %v, want only .ssh", chowned)
		}
	})
}

// TestApplyAndRevokeRefuseUnsafePasswdHomeDirs19533 pins fail-closed validation
// of /etc/passwd field 5 (pw_dir) before creating, chowning, writing, or
// removing any path (including system subpaths, /tmp/*, and control chars).
func TestApplyAndRevokeRefuseUnsafePasswdHomeDirs19533(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533unsafe ops@host"
	uid, gid := os.Getuid(), os.Getgid()

	cases := []struct {
		label  string
		rawDir string
	}{
		{"empty", ""},
		{"root-fs", "/"},
		{"home-root", "/home"},
		{"home-slash", "/home/"},
		{"root-home", "/root"},
		{"root-sub", "/root/ops"},
		{"nonexistent", "/nonexistent"},
		{"nonexistent-sub", "/nonexistent/ops"},
		{"dev-null", "/dev/null"},
		{"proc", "/proc/self"},
		{"sys", "/sys/fs"},
		{"var-empty", "/var/empty"},
		{"var-empty-sub", "/var/empty/ops"},
		{"var-run", "/var/run"},
		{"var-run-sub", "/var/run/ops"},
		{"var-tmp-sub", "/var/tmp/ops"},
		{"run-sub", "/run/ops"},
		{"tmp-exact", "/tmp"},
		{"tmp-sub", "/tmp/ops"},
		{"etc-exact", "/etc"},
		{"etc-sub", "/etc/ssh"},
		{"bin-sub", "/bin/ops"},
		{"sbin-sub", "/sbin/ops"},
		{"usr-sub", "/usr/local/ops"},
		{"lib-sub", "/lib/ops"},
		{"lib64-sub", "/lib64/ops"},
		{"boot-sub", "/boot/ops"},
		{"relative", "home/ops"},
		{"dot-relative", "./ops"},
		{"traversal", "/home/ops/../../etc"},
		{"nul-byte", "/home/ops\x00evil"},
		{"ctrl-char", "/home/ops\x01evil"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			stagePasswdHomeEnv19533(t, "ops", uid, gid, tc.rawDir, false)
			d := &Daemon{}
			err := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:    "ops",
				Class:   "super-user",
				SSHKeys: []string{key},
			}))
			if err == nil {
				t.Fatalf("applySystemLogin accepted unsafe pw_dir %q (#19533)", tc.rawDir)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "ops")); !os.IsNotExist(merr) {
				t.Fatalf("unsafe pw_dir %q left key ownership marker behind (err=%v)", tc.rawDir, merr)
			}
			if _, herr := os.Stat(filepath.Join(homeBaseDir, "ops")); !os.IsNotExist(herr) {
				t.Fatalf("unsafe pw_dir %q fell back to creating %s", tc.rawDir, filepath.Join(homeBaseDir, "ops"))
			}

			// Seed key marker and verify BOTH emptied-key revocation (retained
			// user) AND removed-user deprovision fail closed and retain marker.
			if err := markKeyProvisioned("ops", uid); err != nil {
				t.Fatal(err)
			}
			if rerr := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:  "ops",
				Class: "super-user",
			})); rerr == nil {
				t.Fatalf("emptied-key revocation accepted unsafe pw_dir %q (#19533)", tc.rawDir)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "ops")); merr != nil {
				t.Fatalf("unsafe pw_dir %q dropped key marker during emptied-key revocation: %v", tc.rawDir, merr)
			}
			if derr := d.reconcileAbsentLoginUsers(&config.Config{}); derr == nil {
				t.Fatalf("reconcileAbsentLoginUsers accepted unsafe pw_dir %q (#19533)", tc.rawDir)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "ops")); merr != nil {
				t.Fatalf("unsafe pw_dir %q dropped key marker during deprovision: %v", tc.rawDir, merr)
			}
		})
	}
}

// TestPasswdParseMalformedAndEmptiedKeysAcctErrFailClosed19533 verifies that
// truncated (<6 fields) passwd rows and negative UID/GID entries fail closed
// rather than looking absent, and that applySystemLogin's emptied-key
// revocation surfaces acctErr instead of swallowing it.
func TestPasswdParseMalformedAndEmptiedKeysAcctErrFailClosed19533(t *testing.T) {
	cases := []struct {
		label string
		line  string
	}{
		{"truncated-4-fields", "ops:x:1001:1001\n"},
		{"truncated-5-fields", "ops:x:1001:1001:gecos\n"},
		{"negative-uid", "ops:x:-1:1001::/home/ops:/bin/bash\n"},
		{"negative-gid", "ops:x:1001:-1::/home/ops:/bin/bash\n"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			root := stagePasswdHomeEnv19533(t, "ops", 1001, 1001, "/home/ops", false)
			passwd := filepath.Join(root, "passwd")
			if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/bash\n"+tc.line), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, found, err := lookupPasswdAccountErr("ops"); found || err == nil {
				t.Fatalf("lookupPasswdAccountErr(%s) = (found=%v, err=%v), want (false, non-nil)", tc.label, found, err)
			}
			if err := markKeyProvisioned("ops", 1001); err != nil {
				t.Fatal(err)
			}
			d := &Daemon{}
			if err := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:    "ops",
				Class:   "super-user",
				SSHKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533bad ops@host"},
			})); err == nil {
				t.Fatalf("applySystemLogin(write, %s) = nil, want fail-closed error", tc.label)
			}
			if err := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:  "ops",
				Class: "super-user",
			})); err == nil {
				t.Fatalf("applySystemLogin(emptied keys, %s) = nil, want fail-closed error", tc.label)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "ops")); merr != nil {
				t.Fatalf("key marker dropped on %s passwd parse error: %v", tc.label, merr)
			}
		})
	}
}

// TestApplyAndRevokeRefuseSymlinkedHomeAndAncestor19533 verifies that #14970
// symlink defense covers both pw_dir itself AND any symlinked ancestor above
// pw_dir across apply, emptied-key revocation, and removed-user deprovision.
func TestApplyAndRevokeRefuseSymlinkedHomeAndAncestor19533(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI19533link linkhome@host"
	uid, gid := os.Getuid(), os.Getgid()

	for _, mode := range []string{"symlinked-home", "symlinked-ancestor"} {
		t.Run(mode, func(t *testing.T) {
			linkRoot := t.TempDir()
			victimDir := filepath.Join(linkRoot, "victim")
			var victimKeys, pwDir string
			if mode == "symlinked-home" {
				victimKeys = filepath.Join(victimDir, ".ssh", "authorized_keys")
				pwDir = filepath.Join(linkRoot, "srv", "linkhome")
				if err := os.MkdirAll(filepath.Dir(pwDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victimDir, pwDir); err != nil {
					t.Fatal(err)
				}
			} else {
				// Ancestor <root>/srv/ops -> victimDir, pw_dir = <root>/srv/ops/home.
				victimKeys = filepath.Join(victimDir, "home", ".ssh", "authorized_keys")
				ancestorLink := filepath.Join(linkRoot, "srv", "ops")
				pwDir = filepath.Join(ancestorLink, "home")
				if err := os.MkdirAll(filepath.Dir(ancestorLink), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victimDir, ancestorLink); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Dir(victimKeys), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(victimKeys, []byte("victim-original\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			stagePasswdHomeEnv19533(t, "linkhome", uid, gid, pwDir, true)

			chownCalled := false
			origChown := chownSSHDir
			chownSSHDir = func(dir string, u, g int) error {
				chownCalled = true
				return origChown(dir, u, g)
			}
			t.Cleanup(func() { chownSSHDir = origChown })

			d := &Daemon{}
			err := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:    "linkhome",
				Class:   "super-user",
				SSHKeys: []string{key},
			}))
			if !errors.Is(err, errSSHPathSymlink) || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("applySystemLogin(%s) = %v, want errSSHPathSymlink", mode, err)
			}
			if chownCalled {
				t.Fatalf("chownSSHDir invoked through %s", mode)
			}
			if got, rerr := os.ReadFile(victimKeys); rerr != nil || string(got) != "victim-original\n" {
				t.Fatalf("victim keys altered through %s: %q (err=%v)", mode, got, rerr)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "linkhome")); !os.IsNotExist(merr) {
				t.Fatalf("key marker survived refused %s apply (err=%v)", mode, merr)
			}

			if err := markKeyProvisioned("linkhome", uid); err != nil {
				t.Fatal(err)
			}
			if err := d.applySystemLogin(loginCfg(&config.LoginUser{
				Name:  "linkhome",
				Class: "super-user",
			})); !errors.Is(err, errSSHPathSymlink) {
				t.Fatalf("emptied-key revocation(%s) = %v, want errSSHPathSymlink", mode, err)
			}
			if got, rerr := os.ReadFile(victimKeys); rerr != nil || string(got) != "victim-original\n" {
				t.Fatalf("victim keys deleted/altered by emptied-key revocation(%s): %q (err=%v)", mode, got, rerr)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "linkhome")); merr != nil {
				t.Fatalf("key marker dropped after refused emptied-key revocation(%s): %v", mode, merr)
			}

			if err := d.reconcileAbsentLoginUsers(&config.Config{}); !errors.Is(err, errSSHPathSymlink) {
				t.Fatalf("deprovisionLoginUser(%s) = %v, want errSSHPathSymlink", mode, err)
			}
			if got, rerr := os.ReadFile(victimKeys); rerr != nil || string(got) != "victim-original\n" {
				t.Fatalf("victim keys deleted/altered by deprovisionLoginUser(%s): %q (err=%v)", mode, got, rerr)
			}
			if _, merr := os.Stat(markerPathIn(provisionedKeysDir(), "linkhome")); merr != nil {
				t.Fatalf("key marker dropped after refused deprovisionLoginUser(%s): %v", mode, merr)
			}
		})
	}
}
