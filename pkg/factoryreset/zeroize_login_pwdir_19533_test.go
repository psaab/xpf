package factoryreset

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func permitWipeTmpHomeDir19533(t *testing.T, allow bool) {
	t.Helper()
	orig := allowWipeTmpHomeDir
	allowWipeTmpHomeDir = allow
	t.Cleanup(func() { allowWipeTmpHomeDir = orig })
}

// TestZeroizeRemovesAuthorizedKeysFromCustomPasswdHome19533 pins #19533 parity
// in pkg/factoryreset:
//   - Both account-registry teardown (Step B) and key-only sweep (Step C)
//     resolve authorized_keys from /etc/passwd pw_dir rather than hard-coding
//     /home/<name>.
//   - When an account carries BOTH provisioned-users and provisioned-keys
//     markers and Step B runs userdel (removing the account from /etc/passwd),
//     Step C MUST NOT fall back to /home/<name> and unlink an unrelated file
//     under /home/<name>/.ssh/authorized_keys.
//
// RED-on-revert: pre-fix wipe.go hard-codes filepath.Join(wipeHomeBase, name,
// ".ssh", "authorized_keys"), so custom-home authorized_keys survive and the
// unrelated /home/ops decoy is unlinked.
func TestZeroizeRemovesAuthorizedKeysFromCustomPasswdHome19533(t *testing.T) {
	permitWipeTmpHomeDir19533(t, true)
	root := t.TempDir()
	provDir := filepath.Join(root, "provisioned-users")
	keyDir := filepath.Join(root, "provisioned-keys")
	sudoersDir := filepath.Join(root, "sudoers.d")
	homeBase := filepath.Join(root, "home")
	passwdPath := filepath.Join(root, "passwd")

	opsCustomHome := filepath.Join(root, "srv", "ops-home")
	keyOnlyCustomHome := filepath.Join(root, "opt", "keyops-home")

	mustWriteFile(t, passwdPath, []byte(
		"root:x:0:0:root:/root:/bin/bash\n"+
			"ops:x:1501:1501:ops:"+opsCustomHome+":/bin/bash\n"+
			"keyops:x:1502:1502:keyops:"+keyOnlyCustomHome+":/bin/bash\n"))

	// Registry-owned account "ops" carries BOTH registry AND keys markers
	// (matching production applySystemLogin + useradd), plus key-only "keyops".
	opsMarker := filepath.Join(provDir, "ops")
	opsKeysMarker := filepath.Join(keyDir, "ops")
	keyOpsMarker := filepath.Join(keyDir, "keyops")
	mustWriteFile(t, opsMarker, []byte("1501"))
	mustWriteFile(t, opsKeysMarker, []byte("1501"))
	mustWriteFile(t, keyOpsMarker, []byte("1502"))

	opsKeys := filepath.Join(opsCustomHome, ".ssh", "authorized_keys")
	keyOpsKeys := filepath.Join(keyOnlyCustomHome, ".ssh", "authorized_keys")
	mustWriteFile(t, opsKeys, []byte("ssh-ed25519 AAAAops ops@host\n"))
	mustWriteFile(t, keyOpsKeys, []byte("ssh-ed25519 AAAAkeyops keyops@host\n"))

	// Decoy file under /home/ops must SURVIVE even after Step B's userdel
	// removes "ops" from /etc/passwd and Step C runs wipeSweepProvisionedKeys.
	decoyHomeKeys := filepath.Join(homeBase, "ops", ".ssh", "authorized_keys")
	mustWriteFile(t, decoyHomeKeys, []byte("ssh-ed25519 AAAAdecoy decoy@host\n"))

	deleted := setZeroizeLoginPaths(t, provDir, sudoersDir, homeBase, passwdPath)
	innerUserdel := wipeUserdel
	wipeUserdel = func(name string) ([]byte, error) {
		// Model real userdel removing the account's /etc/passwd line before
		// Step C sweeps provisioned-keys.
		data, err := os.ReadFile(passwdPath)
		if err != nil {
			return nil, err
		}
		var kept []string
		for _, line := range strings.Split(string(data), "\n") {
			if line == "" || strings.HasPrefix(line, name+":") {
				continue
			}
			kept = append(kept, line)
		}
		if err := os.WriteFile(passwdPath, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
			return nil, err
		}
		return innerUserdel(name)
	}

	if err := wipeLoginAccounts(); err != nil {
		t.Fatalf("wipeLoginAccounts returned error: %v", err)
	}

	assertAbsent(t, opsKeys)
	assertAbsent(t, keyOpsKeys)
	assertAbsent(t, opsMarker)
	assertAbsent(t, opsKeysMarker)
	assertAbsent(t, keyOpsMarker)
	assertPresent(t, decoyHomeKeys)

	if len(*deleted) != 1 || (*deleted)[0] != "ops" {
		t.Fatalf("userdel invoked %v, want [ops] only", *deleted)
	}
}

// TestZeroizeRefusesUnsafePasswdHomeAndSymlinkedHome19533 verifies that
// factory reset fails closed (surfaces an error, retains provenance markers,
// skips userdel, and leaves victim files untouched) when an account's pw_dir
// is unsafe, truncated, negative-UID, or traverses a symlinked home or
// symlinked ancestor across BOTH registry and key-only sweeps (#19533, #14970).
func TestZeroizeRefusesUnsafePasswdHomeAndSymlinkedHome19533(t *testing.T) {
	t.Run("unsafe-pwdir-and-subpaths", func(t *testing.T) {
		permitWipeTmpHomeDir19533(t, false)
		for _, badHome := range []string{
			"", "/", "/home", "/root", "/root/ops", "/nonexistent", "/nonexistent/ops",
			"/dev/null", "/proc/self", "/sys/fs", "/var/empty", "/var/empty/ops",
			"/var/run", "/var/run/ops", "/var/tmp/ops", "/run/ops", "/tmp", "/tmp/ops",
			"/etc", "/etc/ssh", "/bin/ops", "/sbin/ops", "/usr/local/ops",
			"/lib/ops", "/lib64/ops", "/boot/ops", "relative/ops", "/home/ops/../etc",
			"/home/ops\x00evil", "/home/ops\x01evil",
		} {
			if _, err := wipeValidateLoginHomeDir("ops", badHome); err == nil {
				t.Errorf("wipeValidateLoginHomeDir(%q) = nil, want refusal", badHome)
			}
		}

		root := t.TempDir()
		provDir := filepath.Join(root, "provisioned-users")
		keyDir := filepath.Join(root, "provisioned-keys")
		sudoersDir := filepath.Join(root, "sudoers.d")
		homeBase := filepath.Join(root, "home")
		passwdPath := filepath.Join(root, "passwd")

		mustWriteFile(t, passwdPath, []byte(
			"root:x:0:0:root:/root:/bin/bash\n"+
				"badreg:x:1601:1601:badreg:/:/bin/bash\n"+
				"badkey:x:1602:1602:badkey:/etc/ssh:/bin/bash\n"+
				"trunc:x:1603:1603\n"+
				"neguid:x:-1:1604:neguid:/home/neguid:/bin/bash\n"))
		regMarker := filepath.Join(provDir, "badreg")
		keyMarker := filepath.Join(keyDir, "badkey")
		truncMarker := filepath.Join(keyDir, "trunc")
		negMarker := filepath.Join(keyDir, "neguid")
		mustWriteFile(t, regMarker, []byte("1601"))
		mustWriteFile(t, keyMarker, []byte("1602"))
		mustWriteFile(t, truncMarker, []byte("1603"))
		mustWriteFile(t, negMarker, []byte("1604"))

		deleted := setZeroizeLoginPaths(t, provDir, sudoersDir, homeBase, passwdPath)

		if err := wipeLoginAccounts(); err == nil {
			t.Fatal("wipeLoginAccounts succeeded despite unsafe/malformed passwd rows (#19533)")
		}
		if len(*deleted) != 0 {
			t.Fatalf("userdel fired %v for account with unsafe pw_dir", *deleted)
		}
		assertPresent(t, regMarker)
		assertPresent(t, keyMarker)
		assertPresent(t, truncMarker)
		assertPresent(t, negMarker)
	})

	for _, tc := range []struct {
		name     string
		registry bool
		ancestor bool
	}{
		{"keyonly-symlinked-home", false, false},
		{"registry-symlinked-home", true, false},
		{"keyonly-symlinked-ancestor", false, true},
		{"registry-symlinked-ancestor", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			permitWipeTmpHomeDir19533(t, true)
			root := t.TempDir()
			provDir := filepath.Join(root, "provisioned-users")
			keyDir := filepath.Join(root, "provisioned-keys")
			sudoersDir := filepath.Join(root, "sudoers.d")
			homeBase := filepath.Join(root, "home")
			passwdPath := filepath.Join(root, "passwd")

			victimDir := filepath.Join(root, "victim")
			var victimKeys, pwDir string
			if tc.ancestor {
				victimKeys = filepath.Join(victimDir, "home", ".ssh", "authorized_keys")
				ancestorLink := filepath.Join(root, "srv", "linkanc")
				pwDir = filepath.Join(ancestorLink, "home")
				if err := os.MkdirAll(filepath.Dir(ancestorLink), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victimDir, ancestorLink); err != nil {
					t.Fatal(err)
				}
			} else {
				victimKeys = filepath.Join(victimDir, ".ssh", "authorized_keys")
				pwDir = filepath.Join(root, "srv", "linkops")
				if err := os.MkdirAll(filepath.Dir(pwDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victimDir, pwDir); err != nil {
					t.Fatal(err)
				}
			}
			mustWriteFile(t, victimKeys, []byte("victim-original\n"))

			mustWriteFile(t, passwdPath, []byte(
				"root:x:0:0:root:/root:/bin/bash\n"+
					"linkops:x:1603:1603:linkops:"+pwDir+":/bin/bash\n"))
			var marker string
			if tc.registry {
				marker = filepath.Join(provDir, "linkops")
			} else {
				marker = filepath.Join(keyDir, "linkops")
			}
			mustWriteFile(t, marker, []byte("1603"))

			deleted := setZeroizeLoginPaths(t, provDir, sudoersDir, homeBase, passwdPath)

			err := wipeLoginAccounts()
			if !errors.Is(err, errWipeSSHPathSymlink) {
				t.Fatalf("wipeLoginAccounts(%s) = %v, want errWipeSSHPathSymlink", tc.name, err)
			}
			if len(*deleted) != 0 {
				t.Fatalf("userdel fired %v on symlinked path (%s)", *deleted, tc.name)
			}
			assertPresent(t, victimKeys)
			assertPresent(t, marker)
		})
	}
}
