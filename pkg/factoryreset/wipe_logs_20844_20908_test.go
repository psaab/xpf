package factoryreset

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestWipeFirewallLogsReportsNonENOENTStatErrors20844 verifies #20844:
// a non-ENOENT os.Stat failure on any of the three synced log directories
// (wipeSecurityLogDir, wipeVarLogDir, wipeRsyslogConfDir) must propagate as an
// error instead of silently skipping wipeSyncDir, while absent directories
// remain harmless and existing directories are synced.
func TestWipeFirewallLogsReportsNonENOENTStatErrors20844(t *testing.T) {
	root := t.TempDir()
	restore := RedirectWipePathsForTesting(root)
	defer restore()

	for _, dir := range []string{wipeSecurityLogDir, wipeVarLogDir, wipeRsyslogConfDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Inject a one-shot non-ENOENT Stat error independently at each sync site.
	targets := []struct {
		name string
		dir  string
	}{
		{"security_log_dir", wipeSecurityLogDir},
		{"var_log_dir", wipeVarLogDir},
		{"rsyslog_conf_dir", wipeRsyslogConfDir},
	}
	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			statErr := errors.New("injected stat EIO on " + tc.name)
			origStat := wipeStat
			t.Cleanup(func() { wipeStat = origStat })
			wipeStat = func(p string) (os.FileInfo, error) {
				if filepath.Clean(p) == filepath.Clean(tc.dir) {
					return nil, statErr
				}
				return origStat(p)
			}
			err := wipeFirewallLogs(ZeroizeLogInventory{})
			if !errors.Is(err, statErr) {
				t.Fatalf("wipeFirewallLogs error = %v, want wrapped %v", err, statErr)
			}
		})
	}

	// Absent directories remain harmless (nil error), while existing dirs sync.
	if err := os.RemoveAll(wipeRsyslogConfDir); err != nil {
		t.Fatal(err)
	}
	synced := map[string]bool{}
	origSync := wipeSyncDir
	t.Cleanup(func() { wipeSyncDir = origSync })
	wipeSyncDir = func(dir string) error {
		synced[filepath.Clean(dir)] = true
		return origSync(dir)
	}
	if err := wipeFirewallLogs(ZeroizeLogInventory{}); err != nil {
		t.Fatalf("wipeFirewallLogs with absent rsyslog dir: %v", err)
	}
	if !synced[filepath.Clean(wipeSecurityLogDir)] || !synced[filepath.Clean(wipeVarLogDir)] {
		t.Fatalf("existing log dirs not synced: %v", synced)
	}
	if synced[filepath.Clean(wipeRsyslogConfDir)] {
		t.Fatalf("absent rsyslog dir should not be synced: %v", synced)
	}
}

// TestWipeFirewallLogsSingleReadDirForSyslogOutputs20908 verifies #20908:
// removing configured syslog outputs performs exactly one ReadDir over
// /var/log regardless of whether 1 or 64 syslog basenames are configured,
// preserves unrelated host files, and handles overlapping basenames cleanly.
func TestWipeFirewallLogsSingleReadDirForSyslogOutputs20908(t *testing.T) {
	for _, count := range []int{1, 64} {
		t.Run(fmt.Sprintf("names_%d", count), func(t *testing.T) {
			root := t.TempDir()
			restore := RedirectWipePathsForTesting(root)
			defer restore()

			if err := os.MkdirAll(wipeVarLogDir, 0o755); err != nil {
				t.Fatal(err)
			}
			// Populate 500 unrelated host log entries.
			for i := 0; i < 500; i++ {
				p := filepath.Join(wipeVarLogDir, fmt.Sprintf("host-unrelated-%03d.log", i))
				if err := os.WriteFile(p, []byte("keep"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			names := make([]string, 0, count+1)
			var expectedRemoved []string
			for i := 0; i < count; i++ {
				base := fmt.Sprintf("fw-out-%02d.log", i)
				names = append(names, base)
				for _, suffix := range []string{"", ".1", ".2.gz"} {
					p := filepath.Join(wipeVarLogDir, base+suffix)
					if err := os.WriteFile(p, []byte("secret"), 0o644); err != nil {
						t.Fatal(err)
					}
					expectedRemoved = append(expectedRemoved, p)
				}
			}
			// Overlapping basename ("fw-out-00.log.1" is both an exact name and a
			// rotation of "fw-out-00.log"): must be removed cleanly with no error.
			names = append(names, "fw-out-00.log.1")

			varLogReads := 0
			origReadDir := wipeReadDir
			t.Cleanup(func() { wipeReadDir = origReadDir })
			wipeReadDir = func(dir string) ([]os.DirEntry, error) {
				if filepath.Clean(dir) == filepath.Clean(wipeVarLogDir) {
					varLogReads++
				}
				return origReadDir(dir)
			}

			if err := wipeFirewallLogs(ZeroizeLogInventory{SyslogFiles: names}); err != nil {
				t.Fatalf("wipeFirewallLogs: %v", err)
			}
			if varLogReads != 1 {
				t.Fatalf("varLog ReadDir count for %d configured names = %d, want exactly 1", count, varLogReads)
			}
			for _, p := range expectedRemoved {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("configured syslog generation %s survived wipe: err=%v", p, err)
				}
			}
			// Spot-check unrelated host files survived untouched.
			for _, idx := range []int{0, 250, 499} {
				p := filepath.Join(wipeVarLogDir, fmt.Sprintf("host-unrelated-%03d.log", idx))
				if _, err := os.Lstat(p); err != nil {
					t.Fatalf("unrelated host log %s missing: %v", p, err)
				}
			}
		})
	}
}
