package factoryreset

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"golang.org/x/sys/unix"
)

// TestRedirectWipePathsIsolatesFRRLogDir19463 pins that
// RedirectWipePathsForTesting automatically relocates wipeFRRLogDir() beneath
// the throwaway root and restores the production "/var/log/frr" path on cleanup.
func TestRedirectWipePathsIsolatesFRRLogDir19463(t *testing.T) {
	if got := wipeFRRLogDir(); got != "/var/log/frr" {
		t.Fatalf("default wipeFRRLogDir() = %q, want /var/log/frr", got)
	}
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	want := filepath.Join(root, "var", "log", "frr")
	if got := wipeFRRLogDir(); got != want {
		restore()
		t.Fatalf("redirected wipeFRRLogDir() = %q, want %q", got, want)
	}
	restore()
	if got := wipeFRRLogDir(); got != "/var/log/frr" {
		t.Fatalf("restored wipeFRRLogDir() = %q, want /var/log/frr", got)
	}
}

// TestPerformZeroizeForeignHostErasesLegacyFRRReloadLogs19463 is the
// RED-on-revert guard for #19463 (G38-R1-F3): on a foreign-host .deb install
// (no /etc/xpf/appliance marker), /var/log is preserved, yet legacy
// /var/log/frr/frr-reload.log and all recognized rotated/compressed generations
// (.gz/.xz/.bz2/.zst, numeric and dateext) MUST be erased while unrelated FRR
// daemon logs and host logs remain untouched.
func TestPerformZeroizeForeignHostErasesLegacyFRRReloadLogs19463(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	if err := os.Remove(wipeApplianceMarkerPath); err != nil {
		t.Fatalf("fixture must start foreign (no appliance marker): %v", err)
	}
	configDir := filepath.Join(root, "etc-xpf")
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name fw; }\n"))

	frrLogDir := wipeFRRLogDir()
	legacyReloadLogs := []string{
		filepath.Join(frrLogDir, "frr-reload.log"),
		filepath.Join(frrLogDir, "frr-reload.log.1"),
		filepath.Join(frrLogDir, "frr-reload.log.2.gz"),
		filepath.Join(frrLogDir, "frr-reload.log.3.xz"),
		filepath.Join(frrLogDir, "frr-reload.log.4.bz2"),
		filepath.Join(frrLogDir, "frr-reload.log.5.zst"),
		filepath.Join(frrLogDir, "frr-reload.log-20261206"),
		filepath.Join(frrLogDir, "frr-reload.log-20261206.xz"),
		filepath.Join(frrLogDir, "frr-reload.log-2026-12-06.gz"),
		filepath.Join(frrLogDir, "frr-reload.log-2026-12-06.bz2"),
		filepath.Join(frrLogDir, "frr-reload.log-2026-12-06.zst"),
	}
	for _, p := range legacyReloadLogs {
		mustWriteFile(t, p, []byte("INFO: neighbor 192.0.2.1 password CleartextBgpSecret19463\n"))
	}

	preserved := map[string]string{
		filepath.Join(frrLogDir, "frr.log"):              "frr daemon log\n",
		filepath.Join(frrLogDir, "bgpd.log"):             "bgpd daemon log\n",
		filepath.Join(frrLogDir, "ospfd.log"):            "ospfd daemon log\n",
		filepath.Join(frrLogDir, "zebra.log"):            "zebra daemon log\n",
		filepath.Join(frrLogDir, "frr-reload.log.keep"):  "operator kept file\n",
		filepath.Join(frrLogDir, "frr-reload.log-other"): "operator file\n",
		filepath.Join(wipeVarLogDir, "syslog"):           "host syslog\n",
	}
	for p, body := range preserved {
		mustWriteFile(t, p, []byte(body))
	}

	origSyncFD := wipeSyncDirFD
	t.Cleanup(func() { wipeSyncDirFD = origSyncFD })
	syncedFRRDir := false
	wipeSyncDirFD = func(dir string, f *os.File) error {
		if filepath.Clean(dir) == filepath.Clean(frrLogDir) {
			syncedFRRDir = true
		}
		return origSyncFD(dir, f)
	}

	if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
		t.Fatalf("foreign-host PerformZeroizeWipe: %v", err)
	}

	for _, p := range legacyReloadLogs {
		assertAbsent(t, p)
	}
	for p, want := range preserved {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("preserved log %s missing after foreign-host zeroize: %v", p, err)
			continue
		}
		if string(got) != want {
			t.Errorf("preserved log %s changed: got %q want %q", p, got, want)
		}
	}
	if !syncedFRRDir {
		t.Errorf("expected wipeSyncDirFD to sync %s for descriptor-bound unlink durability", frrLogDir)
	}
}

// TestZeroizeFRRReloadLogAbsentDirNoOp19463 pins that an absent /var/log/frr
// directory is a clean no-op that never invokes wipeSyncDirFD.
func TestZeroizeFRRReloadLogAbsentDirNoOp19463(t *testing.T) {
	root := t.TempDir()
	seamZeroizeFirewallLogPaths(t, root)
	if err := os.MkdirAll(wipeVarLogDir, 0o755); err != nil {
		t.Fatalf("mkdir var/log: %v", err)
	}

	origSyncFD := wipeSyncDirFD
	t.Cleanup(func() { wipeSyncDirFD = origSyncFD })
	syncCalls := 0
	wipeSyncDirFD = func(dir string, f *os.File) error {
		syncCalls++
		return origSyncFD(dir, f)
	}

	if err := wipeFirewallLogs(ZeroizeLogInventory{}); err != nil {
		t.Fatalf("wipeFirewallLogs with absent /var/log/frr: %v", err)
	}
	if syncCalls != 0 {
		t.Fatalf("wipeSyncDirFD called %d times for absent /var/log/frr, want 0", syncCalls)
	}
}

// TestZeroizeFRRReloadLogRefusesFileSymlink19463 pins that a symlink at
// /var/log/frr/frr-reload.log* (plantable by uid frr in frr-owned /var/log/frr)
// is NEVER followed and NEVER silently unlinked: zeroize fails closed with
// *configstore.FactoryResetSymlinkError across retries while still erasing
// regular siblings.
func TestZeroizeFRRReloadLogRefusesFileSymlink19463(t *testing.T) {
	root := t.TempDir()
	seamZeroizeFirewallLogPaths(t, root)

	frrLogDir := wipeFRRLogDir()
	if err := os.MkdirAll(frrLogDir, 0o755); err != nil {
		t.Fatalf("mkdir frr log dir: %v", err)
	}
	victim := filepath.Join(root, "outside-victim.txt")
	mustWriteFile(t, victim, []byte("precious host file\n"))

	linkPath := filepath.Join(frrLogDir, "frr-reload.log")
	if err := os.Symlink(victim, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	regularSibling := filepath.Join(frrLogDir, "frr-reload.log.1")
	mustWriteFile(t, regularSibling, []byte("legacy rotated secret\n"))

	for attempt := 1; attempt <= 2; attempt++ {
		err := wipeFirewallLogs(ZeroizeLogInventory{})
		var symErr *configstore.FactoryResetSymlinkError
		if !errors.As(err, &symErr) {
			t.Fatalf("attempt %d: expected FactoryResetSymlinkError, got %v", attempt, err)
		}
		if len(symErr.Skipped) != 1 || symErr.Skipped[0].Path != linkPath || symErr.Skipped[0].Target != victim {
			t.Fatalf("attempt %d: skipped = %+v, want [%s -> %s]", attempt, symErr.Skipped, linkPath, victim)
		}
	}
	if _, lerr := os.Lstat(linkPath); lerr != nil {
		t.Errorf("symlink %s should remain un-unlinked on refusal: %v", linkPath, lerr)
	}
	if data, rerr := os.ReadFile(victim); rerr != nil || string(data) != "precious host file\n" {
		t.Errorf("victim %s must be untouched: err=%v data=%q", victim, rerr, data)
	}
	assertAbsent(t, regularSibling)
}

// TestZeroizeFRRReloadLogRefusesDirSymlink19463 pins that if /var/log/frr
// itself is a symlink to an external directory, zeroize refuses via
// openat(O_DIRECTORY|O_NOFOLLOW) and never unlinks files inside the target.
func TestZeroizeFRRReloadLogRefusesDirSymlink19463(t *testing.T) {
	root := t.TempDir()
	seamZeroizeFirewallLogPaths(t, root)

	outsideDir := filepath.Join(root, "outside-logs")
	outsideTarget := filepath.Join(outsideDir, "frr-reload.log")
	mustWriteFile(t, outsideTarget, []byte("outside file\n"))

	frrLogDir := wipeFRRLogDir()
	if err := os.MkdirAll(filepath.Dir(frrLogDir), 0o755); err != nil {
		t.Fatalf("mkdir var/log: %v", err)
	}
	if err := os.Symlink(outsideDir, frrLogDir); err != nil {
		t.Fatalf("symlink frr dir: %v", err)
	}

	err := wipeFirewallLogs(ZeroizeLogInventory{})
	var symErr *configstore.FactoryResetSymlinkError
	if !errors.As(err, &symErr) {
		t.Fatalf("expected FactoryResetSymlinkError for symlinked dir, got %v", err)
	}
	if len(symErr.Skipped) != 1 || symErr.Skipped[0].Path != frrLogDir || symErr.Skipped[0].Target != outsideDir {
		t.Fatalf("skipped = %+v, want [%s -> %s]", symErr.Skipped, frrLogDir, outsideDir)
	}
	assertPresent(t, outsideTarget)
}

// TestZeroizeFRRReloadLogRefusesVarLogSymlinkAndDangling19463 pins that both a
// live symlink and a dangling symlink at wipeVarLogDir fail closed with
// *configstore.FactoryResetSymlinkError without ever traversing out of tree.
func TestZeroizeFRRReloadLogRefusesVarLogSymlinkAndDangling19463(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dangling bool
	}{
		{name: "live-symlink", dangling: false},
		{name: "dangling-symlink", dangling: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			seamZeroizeFirewallLogPaths(t, root)

			targetDir := filepath.Join(root, "outside-var-log")
			outsideLog := filepath.Join(targetDir, "frr", "frr-reload.log")
			if !tc.dangling {
				mustWriteFile(t, outsideLog, []byte("outside secret\n"))
			}
			if err := os.MkdirAll(filepath.Dir(wipeVarLogDir), 0o755); err != nil {
				t.Fatalf("mkdir var: %v", err)
			}
			if err := os.Symlink(targetDir, wipeVarLogDir); err != nil {
				t.Fatalf("symlink var/log: %v", err)
			}

			err := wipeFRRReloadLogsInDir(wipeVarLogDir)
			var symErr *configstore.FactoryResetSymlinkError
			if !errors.As(err, &symErr) {
				t.Fatalf("expected FactoryResetSymlinkError, got %v", err)
			}
			if len(symErr.Skipped) != 1 || symErr.Skipped[0].Path != wipeVarLogDir || symErr.Skipped[0].Target != targetDir {
				t.Fatalf("skipped = %+v, want [%s -> %s]", symErr.Skipped, wipeVarLogDir, targetDir)
			}
			if !tc.dangling {
				assertPresent(t, outsideLog)
			}
		})
	}
}

// TestZeroizeFRRReloadLogRefusesRegularAndFifoDir19463 pins that a regular file
// or FIFO planted at /var/log/frr fails closed with ENOTDIR without blocking.
func TestZeroizeFRRReloadLogRefusesRegularAndFifoDir19463(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, p string)
	}{
		{
			name: "regular-file",
			setup: func(t *testing.T, p string) {
				mustWriteFile(t, p, []byte("not a dir\n"))
			},
		},
		{
			name: "fifo",
			setup: func(t *testing.T, p string) {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatalf("mkdir parent: %v", err)
				}
				if err := unix.Mkfifo(p, 0o600); err != nil {
					t.Fatalf("mkfifo %s: %v", p, err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			seamZeroizeFirewallLogPaths(t, root)
			frrLogDir := wipeFRRLogDir()
			tc.setup(t, frrLogDir)

			err := wipeFirewallLogs(ZeroizeLogInventory{})
			if !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("expected ENOTDIR for %s at %s, got %v", tc.name, frrLogDir, err)
			}
			assertPresent(t, frrLogDir)
		})
	}
}

// TestZeroizeFRRReloadLogRefusesNonRegularEntries19463 pins that non-regular
// entries (a directory or FIFO planted by uid frr at /var/log/frr/frr-reload.log)
// fail closed without blocking and are left untouched.
func TestZeroizeFRRReloadLogRefusesNonRegularEntries19463(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, p string)
	}{
		{
			name: "directory",
			setup: func(t *testing.T, p string) {
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatalf("mkdir fake log dir: %v", err)
				}
			},
		},
		{
			name: "fifo",
			setup: func(t *testing.T, p string) {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatalf("mkdir frr dir: %v", err)
				}
				if err := unix.Mkfifo(p, 0o600); err != nil {
					t.Fatalf("mkfifo %s: %v", p, err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			seamZeroizeFirewallLogPaths(t, root)
			entry := filepath.Join(wipeFRRLogDir(), "frr-reload.log")
			tc.setup(t, entry)

			err := wipeFirewallLogs(ZeroizeLogInventory{})
			if err == nil || !strings.Contains(err.Error(), "non-regular legacy frr-reload log") {
				t.Fatalf("expected non-regular refusal error for %s, got %v", tc.name, err)
			}
			assertPresent(t, entry)
		})
	}
}

// TestZeroizeFRRReloadLogReportsHardlinkAndRetries19463 pins that a hardlinked
// frr-reload.log* (nlink > 1) is refused BEFORE unlinking so Attempt 2 retry
// remains fail-closed across direct wipeFirewallLogs, foreign-host
// PerformZeroizeWipe, and appliance-host PerformZeroizeWipe, while nlink == 1
// sibling generations are still erased.
func TestZeroizeFRRReloadLogReportsHardlinkAndRetries19463(t *testing.T) {
	t.Run("direct-retry", func(t *testing.T) {
		root := t.TempDir()
		seamZeroizeFirewallLogPaths(t, root)

		logPath := filepath.Join(wipeFRRLogDir(), "frr-reload.log")
		siblingPath := filepath.Join(wipeFRRLogDir(), "frr-reload.log.1")
		aliasPath := filepath.Join(root, "frr-reload-alias.log")
		mustWriteFile(t, logPath, []byte("INFO: neighbor 192.0.2.1 password secret\n"))
		mustWriteFile(t, siblingPath, []byte("INFO: rotated secret\n"))
		if err := os.Link(logPath, aliasPath); err != nil {
			t.Fatalf("hardlink: %v", err)
		}

		for attempt := 1; attempt <= 2; attempt++ {
			err := wipeFirewallLogs(ZeroizeLogInventory{})
			var hardErr *configstore.FactoryResetHardlinkError
			if !errors.As(err, &hardErr) {
				t.Fatalf("attempt %d: expected FactoryResetHardlinkError, got %v", attempt, err)
			}
			if len(hardErr.Paths) != 1 || hardErr.Paths[0].Path != logPath || hardErr.Paths[0].Nlink != 2 {
				t.Fatalf("attempt %d: hardlinks = %+v, want [%s nlink=2]", attempt, hardErr.Paths, logPath)
			}
			assertPresent(t, logPath)
			assertPresent(t, aliasPath)
			assertAbsent(t, siblingPath)
		}
	})

	for _, appliance := range []bool{false, true} {
		mode := "foreign-host"
		if appliance {
			mode = "appliance-host"
		}
		t.Run(mode+"-retry", func(t *testing.T) {
			root := t.TempDir()
			hermeticWipe10100(t, root)
			if !appliance {
				if err := os.Remove(wipeApplianceMarkerPath); err != nil {
					t.Fatalf("remove appliance marker: %v", err)
				}
			}
			configDir := filepath.Join(root, "etc-xpf")
			mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
			mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
			mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name fw; }\n"))

			logPath := filepath.Join(wipeFRRLogDir(), "frr-reload.log")
			siblingPath := filepath.Join(wipeFRRLogDir(), "frr-reload.log.1")
			aliasPath := filepath.Join(root, "frr-reload-alias.log")
			otherVarLog := filepath.Join(wipeVarLogDir, "old.log")
			mustWriteFile(t, logPath, []byte("INFO: neighbor 192.0.2.1 password secret\n"))
			mustWriteFile(t, siblingPath, []byte("INFO: rotated secret\n"))
			mustWriteFile(t, otherVarLog, []byte("other var log\n"))
			if err := os.Link(logPath, aliasPath); err != nil {
				t.Fatalf("hardlink: %v", err)
			}

			for attempt := 1; attempt <= 2; attempt++ {
				err := PerformZeroizeWipe(configDir, "xpf.conf", "")
				var hardErr *configstore.FactoryResetHardlinkError
				if !errors.As(err, &hardErr) {
					t.Fatalf("%s attempt %d: expected FactoryResetHardlinkError, got %v", mode, attempt, err)
				}
				found := false
				for _, hp := range hardErr.Paths {
					if hp.Path == logPath && hp.Nlink == 2 {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s attempt %d: hardlinks = %+v, missing %s (nlink=2)", mode, attempt, hardErr.Paths, logPath)
				}
				assertPresent(t, logPath)
				assertPresent(t, aliasPath)
				assertAbsent(t, siblingPath)
			}
			if appliance {
				assertAbsent(t, otherVarLog)
			} else {
				assertPresent(t, otherVarLog)
			}
		})
	}
}

// TestPerformZeroizeApplianceHostGuardsFRRReloadSymlink19463 is the
// RED-on-revert guard for #19463 appliance-host symlink safety: on an appliance
// host (/etc/xpf/appliance present), wipeClearVarLogDir MUST guard /var/log/frr
// BEFORE os.RemoveAll deletes it, surfacing *configstore.FactoryResetSymlinkError,
// keeping the symlink and target untouched across retries, and still clearing
// regular siblings and unrelated /var/log entries.
func TestPerformZeroizeApplianceHostGuardsFRRReloadSymlink19463(t *testing.T) {
	root := t.TempDir()
	hermeticWipe10100(t, root)
	if _, err := os.Stat(wipeApplianceMarkerPath); err != nil {
		t.Fatalf("fixture must start as appliance host: %v", err)
	}
	configDir := filepath.Join(root, "etc-xpf")
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system { host-name fw; }\n"))

	frrLogDir := wipeFRRLogDir()
	if err := os.MkdirAll(frrLogDir, 0o755); err != nil {
		t.Fatalf("mkdir frr log dir: %v", err)
	}
	exfilTarget := filepath.Join(root, "exfil-secrets.log")
	mustWriteFile(t, exfilTarget, []byte("exfiltrated bgp password\n"))

	linkPath := filepath.Join(frrLogDir, "frr-reload.log")
	if err := os.Symlink(exfilTarget, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	regularSibling := filepath.Join(frrLogDir, "frr-reload.log.1")
	mustWriteFile(t, regularSibling, []byte("rotated secret\n"))
	otherVarLog := filepath.Join(wipeVarLogDir, "other.log")
	mustWriteFile(t, otherVarLog, []byte("appliance log\n"))

	for attempt := 1; attempt <= 2; attempt++ {
		err := PerformZeroizeWipe(configDir, "xpf.conf", "")
		var symErr *configstore.FactoryResetSymlinkError
		if !errors.As(err, &symErr) {
			t.Fatalf("attempt %d: expected FactoryResetSymlinkError, got %v", attempt, err)
		}
		if len(symErr.Skipped) != 1 || symErr.Skipped[0].Path != linkPath || symErr.Skipped[0].Target != exfilTarget {
			t.Fatalf("attempt %d: skipped = %+v, want [%s -> %s]", attempt, symErr.Skipped, linkPath, exfilTarget)
		}
		if _, lerr := os.Lstat(linkPath); lerr != nil {
			t.Fatalf("attempt %d: symlink %s must remain un-unlinked: %v", attempt, linkPath, lerr)
		}
		if data, rerr := os.ReadFile(exfilTarget); rerr != nil || string(data) != "exfiltrated bgp password\n" {
			t.Fatalf("attempt %d: target %s must remain untouched: err=%v data=%q", attempt, exfilTarget, rerr, data)
		}
		assertAbsent(t, regularSibling)
		assertAbsent(t, otherVarLog)
	}
}

// TestZeroizeFRRReloadLogPropagatesSyncDirFDError19463 pins that a descriptor-
// bound fsync failure in wipeRemoveFRRReloadLogs is surfaced fail-closed.
func TestZeroizeFRRReloadLogPropagatesSyncDirFDError19463(t *testing.T) {
	root := t.TempDir()
	seamZeroizeFirewallLogPaths(t, root)

	frrLogDir := wipeFRRLogDir()
	mustWriteFile(t, filepath.Join(frrLogDir, "frr-reload.log"), []byte("secret\n"))

	wantErr := errors.New("simulated frr dirfd fsync EIO")
	origSyncFD := wipeSyncDirFD
	t.Cleanup(func() { wipeSyncDirFD = origSyncFD })
	wipeSyncDirFD = func(dir string, f *os.File) error {
		if filepath.Clean(dir) == filepath.Clean(frrLogDir) {
			return wantErr
		}
		return origSyncFD(dir, f)
	}

	err := wipeFirewallLogs(ZeroizeLogInventory{})
	if !errors.Is(err, wantErr) {
		t.Fatalf("wipeFirewallLogs error = %v, want %v", err, wantErr)
	}
}
