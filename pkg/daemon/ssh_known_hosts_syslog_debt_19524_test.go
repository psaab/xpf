package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
)

// installFakeSCP19524 puts a fake `scp` script at the front of PATH that
// records each invocation into markerFile and exits 0. Used to verify
// end-to-end that scpArchiveTransfer never execs scp while ssh_known_hosts
// convergence debt is owed, and succeeds once trust converges (#19524).
func installFakeSCP19524(t *testing.T) (markerFile string) {
	t.Helper()
	binDir := t.TempDir()
	markerFile = filepath.Join(t.TempDir(), "scp-invocations.log")
	script := "#!/bin/sh\necho \"$*\" >> \"" + markerFile + "\"\nexit 0\n"
	scpPath := filepath.Join(binDir, "scp")
	if err := os.WriteFile(scpPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake scp: %v", err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	return markerFile
}

// waitArchiveIdle19524 waits for all in-flight archive site workers to finish.
func waitArchiveIdle19524(t *testing.T, d *Daemon) {
	t.Helper()
	if !d.archiveDebt.waitWorkersTimeout(5 * time.Second) {
		t.Fatal("timed out waiting for archive site workers to finish")
	}
}

func saveSSHKnownHostsSeams19524(t *testing.T) {
	t.Helper()
	origRead := sshKnownHostsReadFileFn
	origWrite := sshKnownHostsWriteFileFn
	origRemove := sshKnownHostsRemoveFileFn
	origSync := sshKnownHostsSyncDirFn
	t.Cleanup(func() {
		sshKnownHostsReadFileFn = origRead
		sshKnownHostsWriteFileFn = origWrite
		sshKnownHostsRemoveFileFn = origRemove
		sshKnownHostsSyncDirFn = origSync
	})
}

func saveSyslogSeams19524(t *testing.T) {
	t.Helper()
	origReadDir := syslogReadDirFn
	origRemove := syslogRemoveFn
	origReadFile := syslogReadFileFn
	origWriteFile := syslogWriteFileFn
	origRestart := rsyslogRestartFn
	t.Cleanup(func() {
		syslogReadDirFn = origReadDir
		syslogRemoveFn = origRemove
		syslogReadFileFn = origReadFile
		syslogWriteFileFn = origWriteFile
		rsyslogRestartFn = origRestart
	})
}

// TestSSHKnownHostsRevocationUnlinkFailureFailClosedAndBlocksArchive19524 pins
// the primary SSH trust revocation defect (#19524):
//   - Clearing `security ssh-known-hosts` when unlinking the managed file fails
//     MUST return a non-nil apply-tail error (fail-closed commit),
//   - MUST latch sshKnownHosts convergence debt,
//   - MUST cause the same apply's `archiveConfig` / `scpArchiveTransfer` to
//     refuse fail-closed rather than trusting the still-present revoked key,
//   - and MUST remove the file and clear debt once I/O recovers on re-assert.
func TestSSHKnownHostsRevocationUnlinkFailureFailClosedAndBlocksArchive19524(t *testing.T) {
	f := newCredentialTailFixture6790(t)
	saveSSHKnownHostsSeams19524(t)
	khPath := withTempSSHKnownHostsPath(t)
	scpMarker := installFakeSCP19524(t)

	f.d.applySem = semaphore.NewWeighted(1)
	f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	// Commit an active config with archival transfer-on-commit and NO
	// ssh-known-hosts (revocation state).
	site := "archive@192.168.0.253:/backups"
	if _, err := f.d.store.SyncApply(
		"system {\n    host-name revoke-19524;\n    archival {\n        configuration {\n            transfer-on-commit;\n            archive-sites {\n                \""+site+"\";\n            }\n        }\n    }\n}\n",
		nil,
	); err != nil {
		t.Fatalf("seed active config: %v", err)
	}

	// Pre-populate a managed ssh_known_hosts holding the key being revoked.
	if err := f.d.applySSHKnownHosts(newTrustCfg()); err != nil {
		t.Fatalf("seed managed ssh_known_hosts: %v", err)
	}
	if _, err := os.Stat(khPath); err != nil {
		t.Fatalf("setup: expected seeded ssh_known_hosts: %v", err)
	}

	// Inject unlink failure during revocation.
	removeSentinel := errors.New("injected EROFS unlink failure")
	var failRemove atomic.Bool
	failRemove.Store(true)
	sshKnownHostsRemoveFileFn = func(p string) error {
		if failRemove.Load() {
			return removeSentinel
		}
		return os.Remove(p)
	}

	// Drive the real applyTailReconciles with empty SSHKnownHosts + archival.
	f.cfg.Security.SSHKnownHosts = nil
	f.cfg.System.Archival = &config.ArchivalConfig{
		TransferOnCommit: true,
		ArchiveSites:     []string{site},
	}
	f.d.archiveTransfer = nil // exercise production d.scpArchiveTransfer

	tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
	waitArchiveIdle19524(t, f.d)

	if tailErr == nil || !errors.Is(tailErr, removeSentinel) {
		t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, removeSentinel)
	}
	if !f.d.sshKnownHostsOwed() {
		t.Fatal("failed ssh_known_hosts revocation must latch sshKnownHosts debt")
	}
	if owed := f.d.ManagedServiceReloadOwed(); !owed[svcReloadSSHKnownHosts] {
		t.Fatalf("ManagedServiceReloadOwed()[%q] = false, want true", svcReloadSSHKnownHosts)
	}
	if fails := f.d.ManagedServiceReloadFailures(); fails[svcReloadSSHKnownHosts] != 1 {
		t.Fatalf("ManagedServiceReloadFailures()[%q] = %d, want 1", svcReloadSSHKnownHosts, fails[svcReloadSSHKnownHosts])
	}

	// The revoked file is still on disk (non-empty), yet scp MUST NOT have run!
	if fi, err := os.Stat(khPath); err != nil || fi.Size() == 0 {
		t.Fatalf("setup premise: revoked ssh_known_hosts should still exist on disk; err=%v", err)
	}
	if data, err := os.ReadFile(scpMarker); err == nil && len(data) > 0 {
		t.Fatalf("scp executed despite pending ssh_known_hosts revocation debt! invocations:\n%s", data)
	}
	pendingSites, archiveFails := f.d.RemoteArchiveStatus()
	if pendingSites != 1 || archiveFails == 0 {
		t.Fatalf("archive debt after trust refusal = (pending=%d, fails=%d), want (pending=1, fails>=1)", pendingSites, archiveFails)
	}

	// Direct d.scpArchiveTransfer must also fail closed while debt is owed.
	tmpCfg := filepath.Join(t.TempDir(), "xpf.conf")
	if err := os.WriteFile(tmpCfg, []byte("system { host-name test; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.d.scpArchiveTransfer(context.Background(), tmpCfg, site); err == nil {
		t.Fatal("d.scpArchiveTransfer succeeded while ssh_known_hosts debt is owed; want fail-closed refusal")
	} else if !strings.Contains(err.Error(), "config archival refused") {
		t.Fatalf("d.scpArchiveTransfer error = %v, want refusal", err)
	}

	// Recover I/O and tick the background re-assert loop.
	failRemove.Store(false)
	f.d.reassertServiceReloadDebtOnce(context.Background())

	if f.d.sshKnownHostsOwed() {
		t.Fatal("sshKnownHosts debt remained latched after I/O recovery and re-assert")
	}
	if _, err := os.Stat(khPath); !os.IsNotExist(err) {
		t.Fatalf("managed ssh_known_hosts still present after recovery re-assert: stat err=%v", err)
	}
	if fails := f.d.ManagedServiceReloadFailures(); fails[svcReloadSSHKnownHosts] != 1 {
		t.Fatalf("failure counter must stay monotonic at 1 after recovery, got %d", fails[svcReloadSSHKnownHosts])
	}
}

// TestSSHKnownHostsRewriteFailureKeyRotationBlocksArchiveAndConverges19524 pins
// key-rotation / rewrite failure: a failed WriteFileAtomic leaves the old key
// on disk, fails the commit closed, blocks scpArchiveTransfer, and converges on
// re-assert so archival unblocks with the NEW key.
func TestSSHKnownHostsRewriteFailureKeyRotationBlocksArchiveAndConverges19524(t *testing.T) {
	f := newCredentialTailFixture6790(t)
	saveSSHKnownHostsSeams19524(t)
	khPath := withTempSSHKnownHostsPath(t)
	scpMarker := installFakeSCP19524(t)

	oldKey := trustKey14692()
	newKey := trustKey14692()
	if oldKey == newKey {
		t.Fatal("generated identical keys")
	}
	site := "archive@192.168.0.253:/backups"

	f.d.applySem = semaphore.NewWeighted(1)
	f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := f.d.store.SyncApply(
		"system {\n    host-name rotate-19524;\n    archival {\n        configuration {\n            transfer-on-commit;\n            archive-sites {\n                \""+site+"\";\n            }\n        }\n    }\n}\n"+
			"security {\n    ssh-known-hosts {\n        host 192.168.0.253 {\n            ssh-ed25519-key \""+newKey+"\";\n        }\n    }\n}\n",
		nil,
	); err != nil {
		t.Fatalf("seed rotated active config: %v", err)
	}

	// Seed old key on disk.
	oldCfg := &config.Config{}
	oldCfg.Security.SSHKnownHosts = map[string][]config.SSHKnownHostKey{
		"192.168.0.253": {{Type: "ssh-ed25519-key", Key: oldKey}},
	}
	if err := f.d.applySSHKnownHosts(oldCfg); err != nil {
		t.Fatalf("seed old key: %v", err)
	}

	// Inject atomic write failure on rotation to newKey.
	writeSentinel := errors.New("injected ENOSPC write failure")
	var failWrite atomic.Bool
	failWrite.Store(true)
	origWrite := sshKnownHostsWriteFileFn
	sshKnownHostsWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
		if failWrite.Load() {
			return writeSentinel
		}
		return origWrite(path, data, perm)
	}

	f.cfg.Security.SSHKnownHosts = map[string][]config.SSHKnownHostKey{
		"192.168.0.253": {{Type: "ssh-ed25519-key", Key: newKey}},
	}
	f.cfg.System.Archival = &config.ArchivalConfig{
		TransferOnCommit: true,
		ArchiveSites:     []string{site},
	}
	f.d.archiveTransfer = nil

	tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
	waitArchiveIdle19524(t, f.d)

	if tailErr == nil || !errors.Is(tailErr, writeSentinel) {
		t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, writeSentinel)
	}
	if !f.d.sshKnownHostsOwed() {
		t.Fatal("failed key-rotation write must latch sshKnownHosts debt")
	}
	// Disk still has oldKey; scp must NOT have run.
	data, err := os.ReadFile(khPath)
	if err != nil || !strings.Contains(string(data), oldKey) {
		t.Fatalf("expected old key still on disk after failed rewrite; err=%v data=%q", err, data)
	}
	if inv, err := os.ReadFile(scpMarker); err == nil && len(inv) > 0 {
		t.Fatalf("scp ran against stale/old host key while rotation debt was owed:\n%s", inv)
	}

	// Recover I/O and re-assert trust convergence.
	failWrite.Store(false)
	f.d.reassertServiceReloadDebtOnce(context.Background())

	if f.d.sshKnownHostsOwed() {
		t.Fatal("sshKnownHosts debt must clear after rotation succeeds")
	}
	data, err = os.ReadFile(khPath)
	if err != nil || !strings.Contains(string(data), newKey) || strings.Contains(string(data), oldKey) {
		t.Fatalf("expected rotated key %q on disk (without %q); err=%v data=%q", newKey, oldKey, err, data)
	}

	// Now remote archive debt retry succeeds using the converged new key!
	f.d.reassertRemoteArchiveDebtOnce(context.Background(), 0)
	waitArchiveIdle19524(t, f.d)

	inv, err := os.ReadFile(scpMarker)
	if err != nil || !strings.Contains(string(inv), site) {
		t.Fatalf("expected scp to succeed after trust converged; err=%v inv=%q", err, inv)
	}
	if pending, _ := f.d.RemoteArchiveStatus(); pending != 0 {
		t.Fatalf("archive pending sites = %d after successful retry, want 0", pending)
	}
}

// TestSSHKnownHostsReadAndSyncDirFailurePaths19524 covers the remaining
// revocation failure arms: ReadFile failure, post-unlink SyncDir failure (which
// must still retry SyncDir even though the file is now ENOENT), and all-invalid
// entries revocation failure.
func TestSSHKnownHostsReadAndSyncDirFailurePaths19524(t *testing.T) {
	t.Run("read_error_during_removal", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		_ = withTempSSHKnownHostsPath(t)
		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed: %v", err)
		}

		readSentinel := errors.New("injected EIO read failure")
		var failRead atomic.Bool
		failRead.Store(true)
		sshKnownHostsReadFileFn = func(p string) ([]byte, error) {
			if failRead.Load() {
				return nil, readSentinel
			}
			return os.ReadFile(p)
		}

		err := d.applySSHKnownHosts(&config.Config{})
		if !errors.Is(err, readSentinel) {
			t.Fatalf("applySSHKnownHosts error = %v, want %v", err, readSentinel)
		}
		if !d.sshKnownHostsOwed() {
			t.Fatal("read error during removal must latch sshKnownHosts debt")
		}

		failRead.Store(false)
		d.reassertServiceReloadDebtOnce(context.Background())
		if d.sshKnownHostsOwed() {
			t.Fatal("store-less re-assert must converge and clear debt once read recovers")
		}
	})

	t.Run("syncdir_error_after_unlink_retries_syncdir_on_enoent", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		khPath := withTempSSHKnownHostsPath(t)
		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed: %v", err)
		}

		syncSentinel := errors.New("injected EIO dir fsync failure")
		var failSync atomic.Bool
		failSync.Store(true)
		var syncCalls atomic.Int32
		origSync := sshKnownHostsSyncDirFn
		sshKnownHostsSyncDirFn = func(dir string) error {
			syncCalls.Add(1)
			if failSync.Load() {
				return syncSentinel
			}
			return origSync(dir)
		}

		err := d.applySSHKnownHosts(&config.Config{})
		if !errors.Is(err, syncSentinel) {
			t.Fatalf("applySSHKnownHosts error = %v, want %v", err, syncSentinel)
		}
		if !d.sshKnownHostsOwed() || !d.sshKnownHostsSyncDirOwed() {
			t.Fatal("SyncDir failure must latch both sshKnownHosts and syncDir debt")
		}
		// File was already unlinked before SyncDir failed.
		if _, statErr := os.Stat(khPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected file unlinked before SyncDir failure; stat err=%v", statErr)
		}
		if err := d.scpArchiveTransfer(context.Background(), "/tmp/fake", "u@h:/dst"); err == nil {
			t.Fatal("d.scpArchiveTransfer must refuse while SyncDir debt is still owed")
		}

		// Recovery retry MUST still invoke SyncDir even though file is ENOENT!
		failSync.Store(false)
		before := syncCalls.Load()
		d.reassertServiceReloadDebtOnce(context.Background())
		if syncCalls.Load() != before+1 {
			t.Fatalf("re-assert SyncDir calls = %d, want 1 (must finish owed dir fsync even on ENOENT)", syncCalls.Load()-before)
		}
		if d.sshKnownHostsOwed() || d.sshKnownHostsSyncDirOwed() {
			t.Fatal("successful SyncDir retry must discharge debt")
		}
	})

	t.Run("all_invalid_entries_revocation_failure", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		_ = withTempSSHKnownHostsPath(t)
		d := &Daemon{}
		if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed: %v", err)
		}

		removeSentinel := errors.New("injected unlink failure on all-invalid revocation")
		sshKnownHostsRemoveFileFn = func(string) error { return removeSentinel }

		invalidCfg := &config.Config{}
		invalidCfg.Security.SSHKnownHosts = map[string][]config.SSHKnownHostKey{
			"*.evil": {{Type: "ssh-ed25519-key", Key: cachedTrustKey14692}},
		}
		err := d.applySSHKnownHosts(invalidCfg)
		if !errors.Is(err, removeSentinel) {
			t.Fatalf("all-invalid revocation error = %v, want %v", err, removeSentinel)
		}
		if !d.sshKnownHostsOwed() {
			t.Fatal("all-invalid revocation unlink failure must latch sshKnownHosts debt")
		}
	})
}

// TestSSHKnownHostsHealthyApplyZeroDebtAllowsArchive19524 is the paired control:
// a healthy apply leaves zero debt and lets d.scpArchiveTransfer proceed.
func TestSSHKnownHostsHealthyApplyZeroDebtAllowsArchive19524(t *testing.T) {
	saveSSHKnownHostsSeams19524(t)
	_ = withTempSSHKnownHostsPath(t)
	scpMarker := installFakeSCP19524(t)

	d := &Daemon{}
	if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
		t.Fatalf("healthy applySSHKnownHosts: %v", err)
	}
	if d.sshKnownHostsOwed() {
		t.Fatal("healthy apply must leave zero sshKnownHosts debt")
	}
	if f := d.ManagedServiceReloadFailures(); f[svcReloadSSHKnownHosts] != 0 {
		t.Fatalf("healthy apply failure count = %d, want 0", f[svcReloadSSHKnownHosts])
	}

	tmpCfg := filepath.Join(t.TempDir(), "xpf.conf")
	if err := os.WriteFile(tmpCfg, []byte("system { host-name ok; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	site := "archive@192.168.0.253:/backups"
	if err := d.scpArchiveTransfer(context.Background(), tmpCfg, site); err != nil {
		t.Fatalf("healthy d.scpArchiveTransfer failed: %v", err)
	}
	inv, err := os.ReadFile(scpMarker)
	if err != nil || !strings.Contains(string(inv), site) {
		t.Fatalf("expected fake scp invocation for %s, got err=%v inv=%q", site, err, inv)
	}
}

// TestSyslogDropinReadDirFailureFailClosedAndConverges19524 pins the silent
// os.ReadDir error discard defect (#19524): failing to enumerate rsyslogConfDir
// during destination removal MUST return a non-nil apply-tail error, latch
// rsyslogFiles debt, and remove the stale drop-in + restart rsyslog on recovery.
func TestSyslogDropinReadDirFailureFailClosedAndConverges19524(t *testing.T) {
	f := newCredentialTailFixture6790(t)
	saveSyslogSeams19524(t)
	f.d.applySem = semaphore.NewWeighted(1)
	f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	// Active config has NO syslog file destinations.
	if _, err := f.d.store.SyncApply("system {\n    host-name syslog-readdir-19524;\n}\n", nil); err != nil {
		t.Fatalf("seed active config: %v", err)
	}

	confDir := t.TempDir()
	origDir := rsyslogConfDir
	rsyslogConfDir = confDir
	t.Cleanup(func() { rsyslogConfDir = origDir })

	stalePath := filepath.Join(confDir, rsyslogDropinPrefix+"removed.conf")
	if err := os.WriteFile(stalePath, []byte("# Managed by xpf — do not edit\n*.*\t/var/log/removed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var restarts atomic.Int32
	rsyslogRestartFn = func() ([]byte, error) {
		restarts.Add(1)
		return nil, nil
	}

	readDirSentinel := errors.New("injected EIO readdir failure")
	var failReadDir atomic.Bool
	failReadDir.Store(true)
	syslogReadDirFn = func(dir string) ([]os.DirEntry, error) {
		if failReadDir.Load() {
			return nil, readDirSentinel
		}
		return os.ReadDir(dir)
	}

	f.cfg.System.Syslog = nil
	tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
	if tailErr == nil || !errors.Is(tailErr, readDirSentinel) {
		t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, readDirSentinel)
	}
	if !f.d.rsyslogFilesOwed() {
		t.Fatal("ReadDir failure must latch rsyslogFiles debt")
	}
	if owed := f.d.ManagedServiceReloadOwed(); !owed[svcReloadRsyslogFiles] {
		t.Fatalf("ManagedServiceReloadOwed()[%q] = false, want true", svcReloadRsyslogFiles)
	}
	if fails := f.d.ManagedServiceReloadFailures(); fails[svcReloadRsyslogFiles] != 1 {
		t.Fatalf("ManagedServiceReloadFailures()[%q] = %d, want 1", svcReloadRsyslogFiles, fails[svcReloadRsyslogFiles])
	}
	if restarts.Load() != 0 {
		t.Fatalf("rsyslog restarted %d times on failed ReadDir, want 0", restarts.Load())
	}

	// Recover I/O and tick re-assert -> stale drop-in removed and rsyslog restarted.
	failReadDir.Store(false)
	f.d.reassertServiceReloadDebtOnce(context.Background())

	if f.d.rsyslogFilesOwed() || f.d.rsyslogRestartOwed() {
		t.Fatalf("debts remained latched after recovery: files=%v restart=%v",
			f.d.rsyslogFilesOwed(), f.d.rsyslogRestartOwed())
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("stale rsyslog drop-in survived recovery re-assert: stat err=%v", err)
	}
	if restarts.Load() != 1 {
		t.Fatalf("rsyslog restarts after recovery = %d, want 1", restarts.Load())
	}
}

// TestSyslogDropinRemoveFailureDoesNotFalseRestartOrClearDebt19524 pins the
// failed-unlink defect (#19524): a failed os.Remove of a stale drop-in MUST
// return a non-nil apply-tail error, MUST NOT set changed=true, MUST NOT
// restart rsyslog against the surviving stale rule, MUST NOT clear an existing
// rsyslogRestart debt, MUST NOT log "rsyslog file configs applied", and MUST
// converge on retry once unlink recovers.
func TestSyslogDropinRemoveFailureDoesNotFalseRestartOrClearDebt19524(t *testing.T) {
	f := newCredentialTailFixture6790(t)
	saveSyslogSeams19524(t)
	f.d.applySem = semaphore.NewWeighted(1)
	f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := f.d.store.SyncApply("system {\n    host-name syslog-remove-19524;\n}\n", nil); err != nil {
		t.Fatalf("seed active config: %v", err)
	}

	confDir := t.TempDir()
	origDir := rsyslogConfDir
	rsyslogConfDir = confDir
	t.Cleanup(func() { rsyslogConfDir = origDir })

	stalePath := filepath.Join(confDir, rsyslogDropinPrefix+"audit.conf")
	if err := os.WriteFile(stalePath, []byte("# Managed by xpf — do not edit\n*.*\t/var/log/audit\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-latch an existing restart debt to prove a failed unlink cannot clear it.
	f.d.noteRsyslogRestartResult(errors.New("prior restart failure"))
	if !f.d.rsyslogRestartOwed() {
		t.Fatal("setup: pre-latched rsyslogRestart debt missing")
	}

	var restarts atomic.Int32
	rsyslogRestartFn = func() ([]byte, error) {
		restarts.Add(1)
		return nil, nil
	}

	removeSentinel := errors.New("injected EPERM remove failure")
	var failRemove atomic.Bool
	failRemove.Store(true)
	syslogRemoveFn = func(p string) error {
		if failRemove.Load() {
			return removeSentinel
		}
		return os.Remove(p)
	}

	logs, restoreLogs := captureSlog(t)
	f.cfg.System.Syslog = nil
	tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
	restoreLogs()

	if tailErr == nil || !errors.Is(tailErr, removeSentinel) {
		t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, removeSentinel)
	}
	if restarts.Load() != 0 {
		t.Fatalf("rsyslog restarted %d times after failed drop-in remove (reloading surviving stale rule!), want 0", restarts.Load())
	}
	if !f.d.rsyslogFilesOwed() {
		t.Fatal("failed stale drop-in remove must latch rsyslogFiles debt")
	}
	if !f.d.rsyslogRestartOwed() {
		t.Fatal("failed stale drop-in remove must NOT clear pre-existing rsyslogRestart debt")
	}
	if strings.Contains(logs.String(), "rsyslog file configs applied") {
		t.Fatalf("must not log 'rsyslog file configs applied' when drop-in remove failed; logs:\n%s", logs.String())
	}

	// Recover I/O and tick re-assert -> removes stale drop-in, restarts rsyslog, clears both debts.
	failRemove.Store(false)
	f.d.reassertServiceReloadDebtOnce(context.Background())

	if f.d.rsyslogFilesOwed() || f.d.rsyslogRestartOwed() {
		t.Fatalf("debts remained latched after recovery: files=%v restart=%v",
			f.d.rsyslogFilesOwed(), f.d.rsyslogRestartOwed())
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("stale drop-in still exists after recovery: stat err=%v", err)
	}
	if restarts.Load() != 1 {
		t.Fatalf("rsyslog restarts after recovery = %d, want 1", restarts.Load())
	}
}

// TestSyslogDropinWriteFailureFailClosedAndConverges19524 pins WriteFileAtomic
// failure in reconcileSyslogDropins: returns non-nil apply-tail error, latches
// rsyslogFiles debt, and converges cleanly on re-assert.
func TestSyslogDropinWriteFailureFailClosedAndConverges19524(t *testing.T) {
	f := newCredentialTailFixture6790(t)
	saveSyslogSeams19524(t)
	f.d.applySem = semaphore.NewWeighted(1)
	f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if _, err := f.d.store.SyncApply(
		"system {\n    host-name syslog-write-19524;\n    syslog {\n        file audit {\n            any info;\n        }\n    }\n}\n",
		nil,
	); err != nil {
		t.Fatalf("seed active config: %v", err)
	}

	confDir := t.TempDir()
	origDir := rsyslogConfDir
	rsyslogConfDir = confDir
	t.Cleanup(func() { rsyslogConfDir = origDir })

	var restarts atomic.Int32
	rsyslogRestartFn = func() ([]byte, error) {
		restarts.Add(1)
		return nil, nil
	}

	writeSentinel := errors.New("injected ENOSPC rsyslog write failure")
	var failWrite atomic.Bool
	failWrite.Store(true)
	origWrite := syslogWriteFileFn
	syslogWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
		if failWrite.Load() {
			return writeSentinel
		}
		return origWrite(path, data, perm)
	}

	f.cfg.System.Syslog = &config.SystemSyslogConfig{
		Files: []*config.SyslogFileConfig{
			{Name: "audit", Selectors: []config.SyslogFacility{{Facility: "any", Severity: "info"}}},
		},
	}

	tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
	if tailErr == nil || !errors.Is(tailErr, writeSentinel) {
		t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, writeSentinel)
	}
	if !f.d.rsyslogFilesOwed() {
		t.Fatal("WriteFileAtomic failure must latch rsyslogFiles debt")
	}
	if restarts.Load() != 0 {
		t.Fatalf("rsyslog restarted %d times when write failed, want 0", restarts.Load())
	}

	// Recover I/O and re-assert.
	failWrite.Store(false)
	f.d.reassertServiceReloadDebtOnce(context.Background())

	if f.d.rsyslogFilesOwed() || f.d.rsyslogRestartOwed() {
		t.Fatalf("debts remained after recovery: files=%v restart=%v",
			f.d.rsyslogFilesOwed(), f.d.rsyslogRestartOwed())
	}
	got, err := os.ReadFile(filepath.Join(confDir, rsyslogDropinPrefix+"audit.conf"))
	if err != nil || !strings.Contains(string(got), "/var/log/audit") {
		t.Fatalf("expected drop-in written on recovery; err=%v content=%q", err, got)
	}
	if restarts.Load() != 1 {
		t.Fatalf("rsyslog restarts after recovery = %d, want 1", restarts.Load())
	}
}

// TestSyslogDropinStorelessReassertFallback19524 verifies that even in a
// store-less direct Daemon fixture (liveConfig12169() == nil), a failed
// drop-in removal converges on reassertServiceReloadDebtOnce using the retained
// desired snapshot.
func TestSyslogDropinStorelessReassertFallback19524(t *testing.T) {
	saveSyslogSeams19524(t)
	confDir := t.TempDir()
	origDir := rsyslogConfDir
	rsyslogConfDir = confDir
	t.Cleanup(func() { rsyslogConfDir = origDir })

	stalePath := filepath.Join(confDir, rsyslogDropinPrefix+"stale.conf")
	if err := os.WriteFile(stalePath, []byte("# Managed by xpf — do not edit\n*.*\t/var/log/stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var restarts atomic.Int32
	rsyslogRestartFn = func() ([]byte, error) {
		restarts.Add(1)
		return nil, nil
	}

	var failRemove atomic.Bool
	failRemove.Store(true)
	syslogRemoveFn = func(p string) error {
		if failRemove.Load() {
			return errors.New("transient remove failure")
		}
		return os.Remove(p)
	}

	d := &Daemon{applySem: semaphore.NewWeighted(1)}
	if err := d.applySyslogFiles(&config.Config{}); err == nil {
		t.Fatal("applySyslogFiles returned nil on injected remove failure")
	}
	if !d.rsyslogFilesOwed() {
		t.Fatal("expected rsyslogFiles debt latched")
	}

	failRemove.Store(false)
	d.reassertServiceReloadDebtOnce(context.Background())

	if d.rsyslogFilesOwed() || d.rsyslogRestartOwed() {
		t.Fatalf("expected debts cleared after store-less re-assert: files=%v restart=%v",
			d.rsyslogFilesOwed(), d.rsyslogRestartOwed())
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatalf("stale drop-in still exists: stat err=%v", err)
	}
	if restarts.Load() != 1 {
		t.Fatalf("rsyslog restarts = %d, want 1", restarts.Load())
	}
}

// TestSyslogDropinMissingDirControl19524 verifies the ENOENT boundary: a
// nonexistent rsyslogConfDir with empty desired set is a clean no-op (hosts
// without rsyslog installed), while a non-empty desired set fails closed.
func TestSyslogDropinMissingDirControl19524(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	changed, err := reconcileSyslogDropins(missingDir, rsyslogDropinPrefix, map[string]string{})
	if err != nil || changed {
		t.Fatalf("empty desired on missing dir = (changed=%v, err=%v), want (false, nil)", changed, err)
	}
	changed, err = reconcileSyslogDropins(missingDir, rsyslogDropinPrefix, map[string]string{
		rsyslogDropinPrefix + "audit.conf": "# Managed by xpf — do not edit\n*.*\t/var/log/audit\n",
	})
	if err == nil || changed {
		t.Fatalf("non-empty desired on missing dir = (changed=%v, err=%v), want (false, non-nil err)", changed, err)
	}
}

// TestReassertServiceReloadDebtFencedOnResetAndShutdown19524 pins the #19524
// reset and shutdown fences: once enterResetGeneration() or
// fenceBackgroundApplies() is latched, reassertServiceReloadDebtOnce MUST NOT
// re-create wiped ssh_known_hosts or rsyslog drop-in files even while
// ActiveConfig() is still in RAM and debt is outstanding.
func TestReassertServiceReloadDebtFencedOnResetAndShutdown19524(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fence func(*Daemon)
	}{
		{"factory_reset", func(d *Daemon) { d.enterResetGeneration() }},
		{"shutdown_fence", func(d *Daemon) { d.fenceBackgroundApplies() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saveSSHKnownHostsSeams19524(t)
			saveSyslogSeams19524(t)
			khPath := withTempSSHKnownHostsPath(t)
			confDir := t.TempDir()
			origDir := rsyslogConfDir
			rsyslogConfDir = confDir
			t.Cleanup(func() { rsyslogConfDir = origDir })

			var restarts atomic.Int32
			rsyslogRestartFn = func() ([]byte, error) {
				restarts.Add(1)
				return nil, nil
			}

			key := trustKey14692()
			d := &Daemon{
				applySem: semaphore.NewWeighted(1),
				store:    newConfigStore(t, filepath.Join(t.TempDir(), "config.db")),
			}
			if _, err := d.store.SyncApply(
				"system {\n    host-name fence-19524;\n    syslog {\n        file audit {\n            any info;\n        }\n    }\n}\n"+
					"security {\n    ssh-known-hosts {\n        host 192.168.0.253 {\n            ssh-ed25519-key \""+key+"\";\n        }\n    }\n}\n",
				nil,
			); err != nil {
				t.Fatalf("seed active config: %v", err)
			}

			// Fail both applies so both debts are latched while disk stays empty
			// (mirroring post-zeroize state).
			sshKnownHostsWriteFileFn = func(string, []byte, os.FileMode) error {
				return errors.New("injected write fail")
			}
			syslogWriteFileFn = func(string, []byte, os.FileMode) error {
				return errors.New("injected syslog write fail")
			}
			live := d.store.ActiveConfig()
			if err := d.applySSHKnownHosts(live); err == nil {
				t.Fatal("setup: expected sshKnownHosts write failure")
			}
			if err := d.applySyslogFiles(live); err == nil {
				t.Fatal("setup: expected applySyslogFiles write failure")
			}

			// Restore healthy FS writers, then engage the reset/shutdown fence.
			sshKnownHostsWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
				return os.WriteFile(path, data, perm)
			}
			syslogWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
				return os.WriteFile(path, data, perm)
			}
			tc.fence(d)

			d.reassertServiceReloadDebtOnce(context.Background())

			if _, err := os.Stat(khPath); !os.IsNotExist(err) {
				t.Fatalf("%s: reassert re-created ssh_known_hosts after fence (stat err=%v)", tc.name, err)
			}
			if _, err := os.Stat(filepath.Join(confDir, rsyslogDropinPrefix+"audit.conf")); !os.IsNotExist(err) {
				t.Fatalf("%s: reassert re-created rsyslog drop-in after fence (stat err=%v)", tc.name, err)
			}
			if restarts.Load() != 0 {
				t.Fatalf("%s: reassert restarted rsyslog %d times after fence, want 0", tc.name, restarts.Load())
			}
		})
	}
}

// TestReassertServiceReloadDebtStoreActiveNilDoesNotResurrect19524 pins the
// distinction between d.store == nil (store-less unit fixture) and
// d.store != nil && ActiveConfig() == nil (commit-confirmed rollback to
// bootstrap or uncompiled active config). Re-assert MUST NEVER replay the
// captured pre-rollback fallback snapshot when a store is wired:
//   - in bootstrap mode, retire any managed residue to empty state & clear debt;
//   - outside bootstrap mode, abstain without writing stale captured files.
func TestReassertServiceReloadDebtStoreActiveNilDoesNotResurrect19524(t *testing.T) {
	t.Run("bootstrap_retires_instead_of_resurrecting", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		saveSyslogSeams19524(t)
		khPath := withTempSSHKnownHostsPath(t)
		confDir := t.TempDir()
		origDir := rsyslogConfDir
		rsyslogConfDir = confDir
		t.Cleanup(func() { rsyslogConfDir = origDir })

		var restarts atomic.Int32
		rsyslogRestartFn = func() ([]byte, error) {
			restarts.Add(1)
			return nil, nil
		}

		// Fresh store has ActiveConfig() == nil (mirroring rollback to bootstrap).
		d := &Daemon{
			applySem: semaphore.NewWeighted(1),
			store:    newConfigStore(t, filepath.Join(t.TempDir(), "config.db")),
		}
		if d.store.ActiveConfig() != nil {
			t.Fatal("setup premise: fresh store must have nil ActiveConfig")
		}

		// Simulate abandoned-commit residue on disk and debt latched from a
		// failed non-empty write of that abandoned commit.
		if err := os.WriteFile(khPath, []byte(sshKnownHostsHeader+"192.168.0.253 ssh-ed25519 "+cachedTrustKey14692+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		staleDropin := filepath.Join(confDir, rsyslogDropinPrefix+"abandoned.conf")
		if err := os.WriteFile(staleDropin, []byte("# Managed by xpf — do not edit\n*.*\t/var/log/abandoned\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		d.noteSSHKnownHostsResult(errors.New("abandoned commit write fail"), false, sshKnownHostsHeader+"10.0.0.9 ssh-ed25519 "+cachedTrustKey14692+"\n")
		d.noteRsyslogFilesResult(errors.New("abandoned commit syslog fail"), map[string]string{
			rsyslogDropinPrefix + "resurrect.conf": "# Managed by xpf — do not edit\n*.*\t/var/log/resurrect\n",
		})
		d.bootstrapMode.Store(true)

		d.reassertServiceReloadDebtOnce(context.Background())

		if _, err := os.Stat(khPath); !os.IsNotExist(err) {
			t.Fatalf("bootstrap re-assert must retire ssh_known_hosts, not resurrect it (stat err=%v)", err)
		}
		if _, err := os.Stat(staleDropin); !os.IsNotExist(err) {
			t.Fatalf("bootstrap re-assert must remove abandoned syslog drop-in (stat err=%v)", err)
		}
		if _, err := os.Stat(filepath.Join(confDir, rsyslogDropinPrefix+"resurrect.conf")); !os.IsNotExist(err) {
			t.Fatal("bootstrap re-assert resurrected captured abandoned syslog drop-in!")
		}
		if d.sshKnownHostsOwed() || d.rsyslogFilesOwed() {
			t.Fatalf("bootstrap retirement must discharge debts: kh=%v syslog=%v", d.sshKnownHostsOwed(), d.rsyslogFilesOwed())
		}
		if restarts.Load() != 1 {
			t.Fatalf("bootstrap drop-in retirement restarts = %d, want 1", restarts.Load())
		}
	})

	t.Run("non_bootstrap_nil_active_abstains", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		saveSyslogSeams19524(t)
		khPath := withTempSSHKnownHostsPath(t)
		confDir := t.TempDir()
		origDir := rsyslogConfDir
		rsyslogConfDir = confDir
		t.Cleanup(func() { rsyslogConfDir = origDir })

		d := &Daemon{
			applySem: semaphore.NewWeighted(1),
			store:    newConfigStore(t, filepath.Join(t.TempDir(), "config.db")),
		}
		// d.store != nil, ActiveConfig() == nil, NOT in bootstrap.
		d.noteSSHKnownHostsResult(errors.New("prior fail"), false, sshKnownHostsHeader+"10.0.0.9 ssh-ed25519 "+cachedTrustKey14692+"\n")
		d.noteRsyslogFilesResult(errors.New("prior fail"), map[string]string{
			rsyslogDropinPrefix + "stale.conf": "# Managed by xpf — do not edit\n*.*\t/var/log/stale\n",
		})

		d.reassertServiceReloadDebtOnce(context.Background())

		if _, err := os.Stat(khPath); !os.IsNotExist(err) {
			t.Fatalf("non-bootstrap nil-active reassert wrote ssh_known_hosts (stat err=%v)", err)
		}
		if _, err := os.Stat(filepath.Join(confDir, rsyslogDropinPrefix+"stale.conf")); !os.IsNotExist(err) {
			t.Fatal("non-bootstrap nil-active reassert wrote captured syslog drop-in")
		}
		if !d.sshKnownHostsOwed() || !d.rsyslogFilesOwed() {
			t.Fatal("abstaining reassert must leave debts outstanding until active config compiles")
		}
	})
}

// TestSSHKnownHostsSyncDirDebtSurvivesInterveningErrors19524 pins that a
// post-unlink SyncDir debt is NOT silently wiped by an intervening ReadFile
// error or a failed non-empty WriteFileAtomic; only a clean convergence clears
// it, and the next empty-config ENOENT retry still runs SyncDir.
func TestSSHKnownHostsSyncDirDebtSurvivesInterveningErrors19524(t *testing.T) {
	t.Run("survives_intervening_read_error", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		_ = withTempSSHKnownHostsPath(t)
		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed: %v", err)
		}

		var failSync atomic.Bool
		failSync.Store(true)
		var syncCalls atomic.Int32
		origSync := sshKnownHostsSyncDirFn
		sshKnownHostsSyncDirFn = func(dir string) error {
			syncCalls.Add(1)
			if failSync.Load() {
				return errors.New("injected SyncDir EIO")
			}
			return origSync(dir)
		}

		// Step 1: unlink succeeds, SyncDir fails -> latches syncDir debt.
		if err := d.applySSHKnownHosts(&config.Config{}); err == nil {
			t.Fatal("expected SyncDir error")
		}
		if !d.sshKnownHostsSyncDirOwed() {
			t.Fatal("setup: expected sshKnownHostsSyncDirOwed=true")
		}

		// Step 2: intervening ReadFile EIO during next removal attempt.
		var failRead atomic.Bool
		failRead.Store(true)
		sshKnownHostsReadFileFn = func(p string) ([]byte, error) {
			if failRead.Load() {
				return nil, errors.New("injected transient ReadFile EIO")
			}
			return os.ReadFile(p)
		}
		if err := d.applySSHKnownHosts(&config.Config{}); err == nil {
			t.Fatal("expected intervening ReadFile error")
		}
		if !d.sshKnownHostsSyncDirOwed() {
			t.Fatal("intervening ReadFile error wiped sshKnownHostsSyncDir debt!")
		}

		// Step 3: both ReadFile and SyncDir recover; ENOENT retry MUST still call SyncDir.
		failRead.Store(false)
		failSync.Store(false)
		before := syncCalls.Load()
		d.reassertServiceReloadDebtOnce(context.Background())
		if syncCalls.Load() != before+1 {
			t.Fatalf("SyncDir calls after recovery = %d, want 1", syncCalls.Load()-before)
		}
		if d.sshKnownHostsOwed() || d.sshKnownHostsSyncDirOwed() {
			t.Fatal("clean convergence must discharge both sshKnownHosts and syncDir debt")
		}
	})

	t.Run("survives_intervening_failed_write", func(t *testing.T) {
		saveSSHKnownHostsSeams19524(t)
		_ = withTempSSHKnownHostsPath(t)
		d := &Daemon{applySem: semaphore.NewWeighted(1)}
		if err := d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed: %v", err)
		}

		var failSync atomic.Bool
		failSync.Store(true)
		var syncCalls atomic.Int32
		origSync := sshKnownHostsSyncDirFn
		sshKnownHostsSyncDirFn = func(dir string) error {
			syncCalls.Add(1)
			if failSync.Load() {
				return errors.New("injected SyncDir EIO")
			}
			return origSync(dir)
		}

		if err := d.applySSHKnownHosts(&config.Config{}); err == nil {
			t.Fatal("expected SyncDir error")
		}
		if !d.sshKnownHostsSyncDirOwed() {
			t.Fatal("setup: expected sshKnownHostsSyncDirOwed=true")
		}

		// Intervening non-empty write fails.
		sshKnownHostsWriteFileFn = func(string, []byte, os.FileMode) error {
			return errors.New("injected ENOSPC write failure")
		}
		if err := d.applySSHKnownHosts(newTrustCfg()); err == nil {
			t.Fatal("expected intervening WriteFileAtomic error")
		}
		if !d.sshKnownHostsSyncDirOwed() {
			t.Fatal("intervening failed non-empty write wiped sshKnownHostsSyncDir debt!")
		}

		// Empty-config retry after recovery must still finish owed SyncDir.
		failSync.Store(false)
		before := syncCalls.Load()
		if err := d.applySSHKnownHosts(&config.Config{}); err != nil {
			t.Fatalf("recovery empty apply: %v", err)
		}
		if syncCalls.Load() != before+1 {
			t.Fatalf("SyncDir calls after recovery = %d, want 1", syncCalls.Load()-before)
		}
		if d.sshKnownHostsOwed() || d.sshKnownHostsSyncDirOwed() {
			t.Fatal("clean convergence must clear both debts")
		}
	})
}

// TestPostPromotionCloseoutRevokesOrLatchesSSHKnownHosts19524 verifies that
// post-promotion aborts before applyTailReconciles step 9.6 (handled by
// closeoutHostAuthOnPostPromotionError) and bootstrap closeout
// (applyBootstrapHostAuthorizationCloseout) reconcile ssh_known_hosts so a
// revoking commit cannot leave a revoked key live for periodic/retry archival.
func TestPostPromotionCloseoutRevokesOrLatchesSSHKnownHosts19524(t *testing.T) {
	t.Run("post_promotion_abort_revokes_immediately_when_fs_healthy", func(t *testing.T) {
		f := newCredentialTailFixture6790(t)
		saveSSHKnownHostsSeams19524(t)
		khPath := withTempSSHKnownHostsPath(t)

		if err := f.d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed managed file: %v", err)
		}
		if _, err := os.Stat(khPath); err != nil {
			t.Fatalf("setup: expected seeded file: %v", err)
		}

		abortSentinel := errors.New("simulated post-promotion C1 abort")
		got := f.d.closeoutHostAuthOnPostPromotionError(abortSentinel, &config.Config{})
		if got != abortSentinel {
			t.Fatalf("healthy closeout wrapped error: got %v, want exact %v", got, abortSentinel)
		}
		if _, err := os.Stat(khPath); !os.IsNotExist(err) {
			t.Fatalf("post-promotion closeout did not remove revoked ssh_known_hosts (stat err=%v)", err)
		}
		if f.d.sshKnownHostsOwed() {
			t.Fatal("healthy closeout must leave zero sshKnownHosts debt")
		}
	})

	t.Run("post_promotion_abort_latches_debt_and_blocks_archive_on_unlink_fail", func(t *testing.T) {
		f := newCredentialTailFixture6790(t)
		saveSSHKnownHostsSeams19524(t)
		_ = withTempSSHKnownHostsPath(t)

		if err := f.d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed managed file: %v", err)
		}

		removeSentinel := errors.New("injected closeout EROFS unlink fail")
		sshKnownHostsRemoveFileFn = func(string) error { return removeSentinel }

		abortSentinel := errors.New("simulated post-promotion C2 abort")
		got := f.d.closeoutHostAuthOnPostPromotionError(abortSentinel, &config.Config{})
		if !errors.Is(got, abortSentinel) || !errors.Is(got, removeSentinel) {
			t.Fatalf("closeout error = %v, want both %v and %v", got, abortSentinel, removeSentinel)
		}
		if !f.d.sshKnownHostsOwed() {
			t.Fatal("failed closeout revocation must latch sshKnownHosts debt")
		}
		if err := f.d.scpArchiveTransfer(context.Background(), "/tmp/fake", "u@h:/dst"); err == nil {
			t.Fatal("d.scpArchiveTransfer must refuse fail-closed after failed post-promotion revocation")
		}
	})

	t.Run("bootstrap_closeout_retires_managed_known_hosts", func(t *testing.T) {
		f := newCredentialTailFixture6790(t)
		saveSSHKnownHostsSeams19524(t)
		khPath := withTempSSHKnownHostsPath(t)

		if err := f.d.applySSHKnownHosts(newTrustCfg()); err != nil {
			t.Fatalf("seed managed file: %v", err)
		}
		if err := f.d.applyBootstrapHostAuthorizationCloseout(nil); err != nil {
			t.Fatalf("applyBootstrapHostAuthorizationCloseout: %v", err)
		}
		if _, err := os.Stat(khPath); !os.IsNotExist(err) {
			t.Fatalf("bootstrap closeout did not remove managed ssh_known_hosts (stat err=%v)", err)
		}
	})
}

// TestReassertRemoteArchiveDebtHoldsBackoffWhileTrustOwed19524 verifies that
// reassertRemoteArchiveDebtOnce holds retained pending sites without accruing
// archive failures or exponential backoff while sshKnownHostsOwed() is true,
// and dispatches immediately on the next tick once trust converges.
func TestReassertRemoteArchiveDebtHoldsBackoffWhileTrustOwed19524(t *testing.T) {
	saveSSHKnownHostsSeams19524(t)
	_ = withTempSSHKnownHostsPath(t)
	scpMarker := installFakeSCP19524(t)

	site := "archive@192.168.0.253:/backups"
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    newConfigStore(t, filepath.Join(t.TempDir(), "config.db")),
	}
	if _, err := d.store.SyncApply(
		"system {\n    host-name backoff-19524;\n    archival {\n        configuration {\n            transfer-on-commit;\n            archive-sites {\n                \""+site+"\";\n            }\n        }\n    }\n}\n"+
			"security {\n    ssh-known-hosts {\n        host 192.168.0.253 {\n            ssh-ed25519-key \""+cachedTrustKey14692+"\";\n        }\n    }\n}\n",
		nil,
	); err != nil {
		t.Fatalf("seed active config: %v", err)
	}

	// Seed one pending site and latch sshKnownHosts debt.
	gen := d.archiveDebt.begin([]string{site})
	d.archiveDebt.record(gen, site, errors.New("initial refusal"))
	d.noteSSHKnownHostsResult(errors.New("trust write owed"), false, sshKnownHostsHeader+"192.168.0.253 ssh-ed25519 "+cachedTrustKey14692+"\n")

	_, failsBefore := d.RemoteArchiveStatus()
	// Multiple ticks with a real backoff interval while trust is owed must NOT
	// dispatch, accrue failures, or advance consecFailures.
	for range 3 {
		d.reassertRemoteArchiveDebtOnce(context.Background(), 30*time.Second)
	}
	waitArchiveIdle19524(t, d)

	pending, failsAfter := d.RemoteArchiveStatus()
	if pending != 1 || failsAfter != failsBefore {
		t.Fatalf("while trust owed: status=(pending=%d, fails=%d), want (1, %d) — must not accrue failures/backoff",
			pending, failsAfter, failsBefore)
	}
	if data, err := os.ReadFile(scpMarker); err == nil && len(data) > 0 {
		t.Fatalf("scp ran while trust was owed:\n%s", data)
	}

	// Trust converges -> immediate next tick with 30s interval dispatches
	// (consecFailures stayed at 1 -> 0 cooldown!) and succeeds.
	d.reassertServiceReloadDebtOnce(context.Background())
	if d.sshKnownHostsOwed() {
		t.Fatal("setup: trust should have converged")
	}
	d.reassertRemoteArchiveDebtOnce(context.Background(), 30*time.Second)
	waitArchiveIdle19524(t, d)

	if pending, _ := d.RemoteArchiveStatus(); pending != 0 {
		t.Fatalf("pending sites after trust converged and next tick = %d, want 0", pending)
	}
	inv, err := os.ReadFile(scpMarker)
	if err != nil || !strings.Contains(string(inv), site) {
		t.Fatalf("expected immediate scp dispatch after trust converged; err=%v inv=%q", err, inv)
	}
}

// TestSyslogDropinPartialFailureAndRealFSFaults19524 covers:
//  1. Partial syslog drop-in failure (1 stale file removed cleanly + 1 failed):
//     changed=true && err!=nil, best-effort rsyslog bounce runs so the landed
//     removal takes effect while rsyslogFiles debt stays latched and "rsyslog
//     file configs applied" is NOT logged; retry removes the remaining file.
//  2. Root-safe real filesystem faults (no seam stubs): EISDIR at
//     sshKnownHostsPath fails both write and removal; ENOTDIR (regular file at
//     rsyslogConfDir) fails reconcileSyslogDropins/applySyslogFiles.
func TestSyslogDropinPartialFailureAndRealFSFaults19524(t *testing.T) {
	t.Run("partial_syslog_dropin_remove_failure", func(t *testing.T) {
		f := newCredentialTailFixture6790(t)
		saveSyslogSeams19524(t)
		f.d.applySem = semaphore.NewWeighted(1)
		f.d.store = newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
		if _, err := f.d.store.SyncApply("system {\n    host-name partial-19524;\n}\n", nil); err != nil {
			t.Fatalf("seed active config: %v", err)
		}

		confDir := t.TempDir()
		origDir := rsyslogConfDir
		rsyslogConfDir = confDir
		t.Cleanup(func() { rsyslogConfDir = origDir })

		okStale := filepath.Join(confDir, rsyslogDropinPrefix+"a-ok.conf")
		failStale := filepath.Join(confDir, rsyslogDropinPrefix+"b-stuck.conf")
		for _, p := range []string{okStale, failStale} {
			if err := os.WriteFile(p, []byte("# Managed by xpf — do not edit\n*.*\t/var/log/x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		var restarts atomic.Int32
		rsyslogRestartFn = func() ([]byte, error) {
			restarts.Add(1)
			return nil, nil
		}

		stuckSentinel := errors.New("injected partial unlink failure")
		var failStuck atomic.Bool
		failStuck.Store(true)
		syslogRemoveFn = func(p string) error {
			if failStuck.Load() && p == failStale {
				return stuckSentinel
			}
			return os.Remove(p)
		}

		logs, restoreLogs := captureSlog(t)
		f.cfg.System.Syslog = nil
		tailErr := f.d.applyTailReconciles(f.cfg, applyPhaseErrors{})
		restoreLogs()

		if tailErr == nil || !errors.Is(tailErr, stuckSentinel) {
			t.Fatalf("applyTailReconciles error = %v, want wrapped %v", tailErr, stuckSentinel)
		}
		if _, err := os.Stat(okStale); !os.IsNotExist(err) {
			t.Fatalf("healthy sibling stale drop-in should have been removed (stat err=%v)", err)
		}
		if _, err := os.Stat(failStale); err != nil {
			t.Fatalf("stuck stale drop-in should still be present (stat err=%v)", err)
		}
		if restarts.Load() != 1 {
			t.Fatalf("partial convergence must bounce rsyslog once for the landed removal; got %d", restarts.Load())
		}
		if !f.d.rsyslogFilesOwed() {
			t.Fatal("partial failure must keep rsyslogFiles debt latched")
		}
		if strings.Contains(logs.String(), "rsyslog file configs applied") {
			t.Fatalf("must not log 'rsyslog file configs applied' on partial failure; logs:\n%s", logs.String())
		}

		// Clear fault and re-assert -> removes b-stuck.conf, bounces rsyslog again, clears debt.
		failStuck.Store(false)
		f.d.reassertServiceReloadDebtOnce(context.Background())
		if f.d.rsyslogFilesOwed() || f.d.rsyslogRestartOwed() {
			t.Fatalf("debts remained after recovery: files=%v restart=%v", f.d.rsyslogFilesOwed(), f.d.rsyslogRestartOwed())
		}
		if _, err := os.Stat(failStale); !os.IsNotExist(err) {
			t.Fatalf("stuck drop-in survived recovery (stat err=%v)", err)
		}
		if restarts.Load() != 2 {
			t.Fatalf("restarts after recovery = %d, want 2", restarts.Load())
		}
	})

	t.Run("real_fs_faults_eisdir_and_enotdir", func(t *testing.T) {
		// Real filesystem faults (no seam stubs): works identically as root or non-root.
		khPath := withTempSSHKnownHostsPath(t)
		if err := os.Mkdir(khPath, 0o755); err != nil {
			t.Fatalf("create EISDIR blocker at sshKnownHostsPath: %v", err)
		}
		d := &Daemon{}
		if err := d.applySSHKnownHosts(newTrustCfg()); err == nil {
			t.Fatal("real-FS EISDIR write to sshKnownHostsPath returned nil, want error")
		}
		if !d.sshKnownHostsOwed() {
			t.Fatal("real-FS EISDIR write must latch sshKnownHosts debt")
		}
		if err := d.applySSHKnownHosts(&config.Config{}); err == nil {
			t.Fatal("real-FS EISDIR removal read on sshKnownHostsPath returned nil, want error")
		}
		if !d.sshKnownHostsOwed() {
			t.Fatal("real-FS EISDIR removal must keep sshKnownHosts debt latched")
		}

		// Real-FS ENOTDIR on rsyslogConfDir (regular file where dir is expected).
		notADir := filepath.Join(t.TempDir(), "rsyslog-not-a-dir")
		if err := os.WriteFile(notADir, []byte("file"), 0o644); err != nil {
			t.Fatal(err)
		}
		origDir := rsyslogConfDir
		rsyslogConfDir = notADir
		t.Cleanup(func() { rsyslogConfDir = origDir })

		if err := d.applySyslogFiles(&config.Config{}); err == nil {
			t.Fatal("real-FS ENOTDIR on rsyslogConfDir returned nil, want error")
		}
		if !d.rsyslogFilesOwed() {
			t.Fatal("real-FS ENOTDIR must latch rsyslogFiles debt")
		}
	})
}
