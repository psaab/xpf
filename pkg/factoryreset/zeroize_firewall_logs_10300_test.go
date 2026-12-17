package factoryreset

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// TestPerformZeroizeWipeErasesFirewallLogs10300 is the RED-on-revert guard for
// the complete firewall-log surface. It uses the same shared wipe primitive
// both gRPC and the console call, with every host path seamed into a temp tree.
// The pre-fix primitive returns clean while these fixtures remain on disk.

// TestPerformZeroizeWipeErasesFirewallLogs10300 is the RED-on-revert guard for
// the complete firewall-log surface. It uses the same shared wipe primitive
// both gRPC and the console call, with every host path seamed into a temp tree.
// The pre-fix primitive returns clean while these fixtures remain on disk.
func TestPerformZeroizeWipeErasesFirewallLogs10300(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "etc", "xpf")
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
	mustWriteFile(t, filepath.Join(configDir, "xpf.conf"), []byte("system {}\n"))
	hermeticWipe10100(t, root)
	varLog := filepath.Join(root, "var", "log")
	securityDir := filepath.Join(varLog, "xpf")
	flowDir := filepath.Join(varLog, "xpf-flow-trace")
	rsyslogDir := filepath.Join(root, "etc", "rsyslog.d")
	origVarLog, origSecurityDir, origFlowDir, origRsyslogDir :=
		wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir
	t.Cleanup(func() {
		wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir =
			origVarLog, origSecurityDir, origFlowDir, origRsyslogDir
	})
	wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir =
		varLog, securityDir, flowDir, rsyslogDir

	// Static security log and its local-writer generations.
	for _, name := range []string{"security.log", "security.log.1", "security.log.1.gz"} {
		mustWriteFile(t, filepath.Join(securityDir, name), []byte("prior security event"))
	}
	// Dedicated interactive monitor flow-trace namespace is entirely xpf-owned.
	mustWriteFile(t, filepath.Join(flowDir, "monitor.log"), []byte("prior monitor flow"))
	mustWriteFile(t, filepath.Join(flowDir, "monitor.log.1"), []byte("prior monitor flow"))
	// Configured persistent trace lives in the dedicated flow-trace dir
	// since #16576 (not /var/log/<basename>); it is erased with that dir.
	for _, name := range []string{"xpf-flow-trace/trace.log", "xpf-flow-trace/trace.log.1", "xpf-flow-trace/trace.log.1.gz"} {
		mustWriteFile(t, filepath.Join(varLog, name), []byte("prior persistent flow"))
	}
	mustWriteFile(t, filepath.Join(varLog, "auth.log"), []byte("host auth log"))
	// Configured rsyslog outputs, including common host logrotate forms.
	for _, name := range []string{"messages", "messages.1", "messages.1.gz", "messages-20260918", "messages-2026-09-18.gz", "audit"} {
		mustWriteFile(t, filepath.Join(varLog, name), []byte("prior firewall syslog"))
	}
	mustWriteFile(t, filepath.Join(rsyslogDir, "10-xpf-messages.conf"), []byte("*.*\t/var/log/messages\n"))
	mustWriteFile(t, filepath.Join(rsyslogDir, "10-xpf-audit.conf"), []byte("*.*\t/var/log/audit\n"))
	mustWriteFile(t, filepath.Join(rsyslogDir, "50-default.conf"), []byte("*.*\t/var/log/syslog\n"))
	// The image seal's `logfiles` operation clears prior-tenant host logs as
	// well as the narrower xpf syslog/trace outputs asserted below.
	for _, name := range []string{"messages-other", "auth.log", "operator log"} {
		mustWriteFile(t, filepath.Join(varLog, name), []byte("prior tenant log"))
	}

	inv := ZeroizeLogInventory{SyslogFiles: []string{"messages", "audit", "operator log"}, TraceFile: "trace.log"}
	if err := PerformZeroizeWipeWithLogInventory(configDir, "xpf.conf", "", inv); err != nil {
		t.Fatalf("PerformZeroizeWipeWithLogInventory returned error: %v", err)
	}

	for _, name := range []string{
		"xpf/security.log", "xpf/security.log.1", "xpf/security.log.1.gz",
		"xpf-flow-trace/monitor.log", "xpf-flow-trace/monitor.log.1",
		"xpf-flow-trace/trace.log", "xpf-flow-trace/trace.log.1", "xpf-flow-trace/trace.log.1.gz",
		"messages", "messages.1", "messages.1.gz", "messages-20260918", "messages-2026-09-18.gz", "audit",
	} {
		assertAbsent(t, filepath.Join(varLog, name))
	}
	for _, name := range []string{"10-xpf-messages.conf", "10-xpf-audit.conf"} {
		assertAbsent(t, filepath.Join(rsyslogDir, name))
	}
	assertPresent(t, filepath.Join(rsyslogDir, "50-default.conf"))
	// #16576: the trace basename no longer resolves under /var/log, so the
	// named-generation leg cannot reach a host log there — on this
	// appliance-seamed tree the wholesale `logfiles` leg clears /var/log
	// regardless, so auth.log is absent for that reason, not because the
	// trace name steered the wipe onto it.
	for _, name := range []string{"messages-other", "auth.log", "operator log"} {
		assertAbsent(t, filepath.Join(varLog, name))
	}
}

// TestZeroizeFirewallLogsReportsHardlinks10300 pins that every firewall-log
// leg attests inode aliases before unlinking: the managed name disappears, but
// a surviving sibling keeps the bytes and must make zeroize fail closed.
func TestZeroizeFirewallLogsReportsHardlinks10300(t *testing.T) {
	root := t.TempDir()
	seamZeroizeFirewallLogPaths(t, root)
	varLog := filepath.Join(root, "var", "log")
	flowDir := filepath.Join(varLog, "xpf-flow-trace")
	syslogPath := filepath.Join(varLog, "messages")
	flowPath := filepath.Join(flowDir, "monitor.log")
	syslogAlias := filepath.Join(root, "messages-alias")
	flowAlias := filepath.Join(root, "flow-alias")
	mustWriteFile(t, syslogPath, []byte("syslog"))
	mustWriteFile(t, flowPath, []byte("flow"))
	if err := os.Link(syslogPath, syslogAlias); err != nil {
		t.Fatalf("syslog hardlink: %v", err)
	}
	if err := os.Link(flowPath, flowAlias); err != nil {
		t.Fatalf("flow hardlink: %v", err)
	}

	err := wipeFirewallLogs(ZeroizeLogInventory{SyslogFiles: []string{"messages"}})
	var hardErr *configstore.FactoryResetHardlinkError
	if !errors.As(err, &hardErr) {
		t.Fatalf("expected FactoryResetHardlinkError, got %v", err)
	}
	if len(hardErr.Paths) != 2 {
		t.Fatalf("hardlink census = %+v, want managed syslog and flow paths", hardErr.Paths)
	}
	assertAbsent(t, syslogPath)
	assertAbsent(t, flowPath)
	assertPresent(t, syslogAlias)
	assertPresent(t, flowAlias)
}

// seamZeroizeFirewallLogPaths keeps direct PerformZeroizeWipe tests hermetic
// now that the exported primitive includes the static firewall-log leg and
// the day-0 loader gate.
func seamZeroizeFirewallLogPaths(t *testing.T, root string) {
	t.Helper()
	varLog := filepath.Join(root, "var", "log")
	securityDir := filepath.Join(varLog, "xpf")
	flowDir := filepath.Join(varLog, "xpf-flow-trace")
	rsyslogDir := filepath.Join(root, "etc", "rsyslog.d")
	origVarLog, origSecurityDir, origFlowDir, origRsyslogDir :=
		wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir
	origPendingPath := configstore.FactoryResetPendingPath
	configstore.FactoryResetPendingPath = filepath.Join(root, "etc", "xpf", configstore.Day0ConfigAppliedBase)
	t.Cleanup(func() { configstore.FactoryResetPendingPath = origPendingPath })
	t.Cleanup(func() {
		wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir =
			origVarLog, origSecurityDir, origFlowDir, origRsyslogDir
	})
	wipeVarLogDir, wipeSecurityLogDir, wipeFlowTraceDir, wipeRsyslogConfDir =
		varLog, securityDir, flowDir, rsyslogDir
}

func TestInterruptedZeroizeRemainsFailClosedAndReplaysInventory10742(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "custom-config")
	loaderDir := filepath.Join(root, "etc", "xpf")
	configFile := filepath.Join(configDir, "xpf.conf")
	activeDB := filepath.Join(configDir, ".configdb", "active.json")
	mustWriteFile(t, activeDB, []byte("{}"))
	mustWriteFile(t, filepath.Join(configDir, ".configdb", "master.key"), []byte("key"))
	mustWriteFile(t, configFile, []byte("system { host-name prior-tenant; }\n"))
	mustWriteFile(t, filepath.Join(configDir, ".config.journal"), []byte("zeroize record\n"))
	hermeticWipe10100(t, root)

	const secret = "prior-tenant-secret-10742"
	rendered := filepath.Join(root, "rendered", "frr", "frr.conf")
	mustWriteFile(t, rendered, []byte("! BEGIN BPFRX MANAGED CONFIG - do not edit this section\n"+secret+"\n! END BPFRX MANAGED CONFIG\n"))

	varLog := filepath.Join(root, "var", "log")
	mustWriteFile(t, filepath.Join(varLog, "trace-10742.log"), []byte("trace"))
	mustWriteFile(t, filepath.Join(varLog, "syslog-10742.log"), []byte("syslog"))
	// #20914: include two persistent Tailscale state directories plus one
	// unrelated directory so interrupted-reset replay verifies the persisted
	// TailscaleStateDirs JSON field after config and caller inventory are gone.
	tsDirA := filepath.Join(root, "var", "lib", "ts-replay-a")
	tsDirB := filepath.Join(root, "var", "lib", "ts-replay-b")
	tsUnrelated := filepath.Join(root, "var", "lib", "ts-unrelated")
	tsIDA := filepath.Join(tsDirA, "node-identity.json")
	tsIDB := filepath.Join(tsDirB, "node-identity.json")
	tsUnrelatedID := filepath.Join(tsUnrelated, "node-identity.json")
	mustWriteFile(t, tsIDA, []byte(`{"machine_priv_hex":"aa"}`))
	mustWriteFile(t, tsIDB, []byte(`{"machine_priv_hex":"bb"}`))
	mustWriteFile(t, tsUnrelatedID, []byte(`{"machine_priv_hex":"cc"}`))
	inventory := ZeroizeLogInventory{
		TraceFile:          "trace-10742.log",
		SyslogFiles:        []string{"syslog-10742.log"},
		TailscaleStateDirs: []string{tsDirA, tsDirB},
	}
	customArchive := filepath.Join(root, "custom-archive")
	archiveSecret := filepath.Join(customArchive, "config.conf")
	mustWriteFile(t, archiveSecret, []byte(secret))

	// Stop after the durable marker replacement and before any wipe leg. The
	// existing loader gate must skip medium probing, and Store.Load must
	// classify the versioned stamp as an interrupted reset.
	record, err := beginZeroize(configDir, "xpf.conf", customArchive, inventory)
	if err != nil {
		t.Fatalf("write zeroize intent: %v", err)
	}
	loaderMarker := configstore.FactoryResetPendingPath
	configMarker := filepath.Join(configDir, configstore.FactoryResetPendingBase)
	if record.ArchiveDir != customArchive {
		t.Fatalf("pending record archive dir = %q, want %q", record.ArchiveDir, customArchive)
	}
	assertPresent(t, loaderMarker)
	assertPresent(t, configMarker)
	if _, err := beginZeroize(filepath.Join(root, "other-config"), "xpf.conf", "", ZeroizeLogInventory{}); err == nil {
		t.Fatal("pending reset replayed against a different config root")
	}
	assertDay0LoaderSkipsMedia(t, loaderDir)
	store, err := configstore.New(configFile)
	if err != nil {
		t.Fatalf("create config store before wipe: %v", err)
	}
	loadErr := store.Load()
	if !errors.Is(loadErr, configstore.ErrFactoryResetPending) ||
		!errors.Is(loadErr, configstore.ErrConfigAbsentWithHistory) {
		t.Fatalf("pre-wipe Load error = %v, want fail-closed reset marker", loadErr)
	}
	assertPresent(t, activeDB)
	assertPresent(t, configFile)

	originalSync := wipeSyncDir
	t.Cleanup(func() { wipeSyncDir = originalSync })
	interrupt := errors.New("simulated interruption after config-state unlink")
	configSyncFailed := false
	wipeSyncDir = func(dir string) error {
		if filepath.Clean(dir) == filepath.Clean(configDir) && !configSyncFailed {
			configSyncFailed = true
			if data, err := os.ReadFile(rendered); err != nil || strings.Contains(string(data), secret) {
				t.Errorf("rendered credential leg had not run before the config leg: err=%v content=%q", err, data)
			}
			return interrupt
		}
		return originalSync(dir)
	}

	err = performWipeWithLogInventory(configDir, "xpf.conf", customArchive, inventory, wipeComplete)
	if !errors.Is(err, interrupt) || !configSyncFailed {
		t.Fatalf("wipe error = %v, want simulated post-config interruption", err)
	}
	assertAbsent(t, activeDB)
	assertAbsent(t, configFile)
	if data, err := os.ReadFile(rendered); err != nil || strings.Contains(string(data), secret) {
		t.Fatalf("rendered credential survived the interrupted wipe: err=%v content=%q", err, data)
	}
	assertAbsent(t, filepath.Join(varLog, "trace-10742.log"))
	assertAbsent(t, filepath.Join(varLog, "syslog-10742.log"))
	assertAbsent(t, tsIDA)
	assertAbsent(t, tsIDB)
	assertPresent(t, tsUnrelatedID)

	// A fresh Store.Load must refuse the apparent empty/factory state instead
	// of permitting day-0 import or normal takeover.
	store, err = configstore.New(configFile)
	if err != nil {
		t.Fatalf("create config store: %v", err)
	}
	loadErr = store.Load()
	if !errors.Is(loadErr, configstore.ErrFactoryResetPending) ||
		!errors.Is(loadErr, configstore.ErrConfigAbsentWithHistory) {
		t.Fatalf("Load error = %v, want fail-closed interrupted-reset marker", loadErr)
	}

	// The retry deliberately supplies the empty values a post-wipe Store would
	// have. The pending record must restore the original archive path and log
	// inventory (including TailscaleStateDirs, #20914); the custom archive
	// remains an explicit incomplete-reset error.
	mustWriteFile(t, filepath.Join(varLog, "trace-10742.log"), []byte("late trace generation"))
	mustWriteFile(t, filepath.Join(varLog, "syslog-10742.log"), []byte("late syslog generation"))
	mustWriteFile(t, tsIDA, []byte(`{"machine_priv_hex":"replanted-a"}`))
	mustWriteFile(t, tsIDB, []byte(`{"machine_priv_hex":"replanted-b"}`))
	retryErr := performWipeWithLogInventory(configDir, "xpf.conf", "", ZeroizeLogInventory{}, wipeComplete)
	var archiveSkipped *configstore.ArchiveDirSkippedError
	if !errors.As(retryErr, &archiveSkipped) {
		t.Fatalf("retry error = %v, want persisted custom archive ownership failure", retryErr)
	}
	if archiveSkipped.Dir != customArchive {
		t.Fatalf("retry skipped archive %q, want persisted path %q", archiveSkipped.Dir, customArchive)
	}
	assertAbsent(t, filepath.Join(varLog, "trace-10742.log"))
	assertAbsent(t, filepath.Join(varLog, "syslog-10742.log"))
	assertAbsent(t, tsIDA)
	assertAbsent(t, tsIDB)
	assertPresent(t, tsUnrelatedID)
	assertPresent(t, archiveSecret)
	if _, err := os.Stat(loaderMarker); err != nil {
		t.Fatalf("incomplete retry removed loader marker: %v", err)
	}
	if _, err := os.Stat(configMarker); err != nil {
		t.Fatalf("incomplete retry removed config-root marker: %v", err)
	}

	t.Run("successful reset clears loader gate", func(t *testing.T) {
		root := t.TempDir()
		configDir := filepath.Join(root, "custom-config")
		loaderDir := filepath.Join(root, "etc", "xpf")
		configFile := filepath.Join(configDir, "xpf.conf")
		mustWriteFile(t, filepath.Join(configDir, ".configdb", "active.json"), []byte("{}"))
		mustWriteFile(t, configFile, []byte("system { host-name prior-tenant; }\n"))
		mustWriteFile(t, filepath.Join(loaderDir, configstore.Day0ConfigAppliedBase),
			[]byte("applied xpf.conf from /dev/test at 2026-09-25T00:00:00Z\n"))
		hermeticWipe10100(t, root)

		if err := PerformZeroizeWipe(configDir, "xpf.conf", ""); err != nil {
			t.Fatalf("complete factory reset: %v", err)
		}
		assertAbsent(t, configstore.FactoryResetPendingPath)
		assertAbsent(t, filepath.Join(configDir, configstore.FactoryResetPendingBase))

		store, err := configstore.New(configFile)
		if err != nil {
			t.Fatalf("create post-reset config store: %v", err)
		}
		if err := store.Load(); errors.Is(err, configstore.ErrFactoryResetPending) {
			t.Fatalf("post-reset Load still sees pending marker: %v", err)
		}
		assertDay0LoaderProbesMedia(t, loaderDir)
	})
}

func TestZeroizeRejectsDay0MarkerBasenameCollision10742(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "custom-config")
	configBase := configstore.FactoryResetPendingBase
	configFile := filepath.Join(configDir, configBase)
	const contents = "operator config using the reserved marker basename"
	mustWriteFile(t, configFile, []byte(contents))
	hermeticWipe10100(t, root)

	err := PerformZeroizeWipe(configDir, configBase, "")
	if err == nil || !strings.Contains(err.Error(), "conflicts with the reset marker") {
		t.Fatalf("zeroize error = %v, want reset-marker basename conflict", err)
	}
	data, err := os.ReadFile(configFile)
	if err != nil || string(data) != contents {
		t.Fatalf("config was changed before collision refusal: err=%v contents=%q", err, data)
	}
	assertAbsent(t, configstore.FactoryResetPendingPath)
}

func TestCompleteZeroizeKeepsLoaderGateUntilConfigMarkerDurable10742(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "custom-config")
	loaderDir := filepath.Join(root, "etc", "xpf")
	hermeticWipe10100(t, root)

	record, err := beginZeroize(configDir, "xpf.conf", "", ZeroizeLogInventory{})
	if err != nil {
		t.Fatalf("begin zeroize: %v", err)
	}
	loaderMarker := configstore.FactoryResetPendingPath
	originalSync := wipeSyncDir
	t.Cleanup(func() { wipeSyncDir = originalSync })
	syncFailure := errors.New("simulated config-marker directory sync failure")
	var syncOrder []string
	wipeSyncDir = func(dir string) error {
		syncOrder = append(syncOrder, filepath.Clean(dir))
		if filepath.Clean(dir) == filepath.Clean(configDir) {
			if err := originalSync(dir); err != nil {
				return err
			}
			return syncFailure
		}
		return originalSync(dir)
	}

	if err := completeZeroize(record, wipeComplete); !errors.Is(err, syncFailure) {
		t.Fatalf("complete zeroize error = %v, want config-marker sync failure", err)
	}
	if len(syncOrder) == 0 || syncOrder[0] != filepath.Clean(configDir) {
		t.Fatalf("marker sync order = %v, want custom config root first", syncOrder)
	}
	if _, err := os.Stat(loaderMarker); err != nil {
		t.Fatalf("loader gate was removed before config-marker durability: %v", err)
	}
	configMarker := filepath.Join(configDir, configstore.FactoryResetPendingBase)
	if _, err := os.Lstat(configMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config-root marker error = %v, want marker durably removed", err)
	}
	store, err := configstore.New(filepath.Join(configDir, "xpf.conf"))
	if err != nil {
		t.Fatalf("create store for interrupted reset: %v", err)
	}
	if err := store.Load(); !errors.Is(err, configstore.ErrFactoryResetPending) {
		t.Fatalf("Load with loader marker only = %v, want ErrFactoryResetPending", err)
	}
	assertDay0LoaderSkipsMedia(t, loaderDir)
}

func assertDay0LoaderSkipsMedia(t *testing.T, loaderDir string) {
	t.Helper()
	output := runDay0Loader(t, loaderDir)
	if !strings.Contains(output, "day-0 config already applied") || strings.Contains(output, "DAY0_PROBED") {
		t.Fatalf("day-0 loader did not honor the pending reset stamp: %s", output)
	}
}

func assertDay0LoaderProbesMedia(t *testing.T, loaderDir string) {
	t.Helper()
	output := runDay0Loader(t, loaderDir)
	if !strings.Contains(output, "DAY0_PROBED") {
		t.Fatalf("day-0 loader did not resume probing after completed reset: %s", output)
	}
}

func runDay0Loader(t *testing.T, loaderDir string) string {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve regression-test source path")
	}
	loader := filepath.Join(filepath.Dir(sourceFile), "..", "..", "scripts", "image", "xpf-day0-config")
	// #18736: read the sourced loader in the Go test process before bash runs
	// it so Go's testlog emits an "open" record (content-hashed by cmd/go's
	// test cache with the 2s modTimeCutoff guard) for scripts/image/xpf-day0-config.
	if _, err := os.ReadFile(loader); err != nil {
		t.Fatalf("read day-0 loader at %s: %v", loader, err)
	}
	script := `export XPF_DAY0_SOURCE_ONLY=1
source "$1" || exit 99
XPF_DIR="$2"
REJECT_MARKER="$XPF_DIR/.day0-config-rejected"
MNT="$XPF_DIR/mnt"
STAMP="$XPF_DIR/.day0-config-applied"
XPFD=/bin/true
probe_devices() { printf 'fake-device\n'; echo DAY0_PROBED >&2; }
try_device() { return 1; }
main
`
	cmd := exec.Command("bash", "-c", script, "loader-test", loader, loaderDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run day-0 loader: %v: %s", err, output)
	}
	return string(output)
}

// TestDay0LoaderTestlogRecordsOpen18736 pins the #18736 cache-invalidation
// guard: re-executing the day-0 loader test with -test.testlogfile must emit
// an "open" record for scripts/image/xpf-day0-config so cmd/go content-hashes
// it via hashOpen (including its 2s modTimeCutoff guard). Reverting
// os.ReadFile(loader) to os.Stat(loader) or removing it turns this test RED.
func TestDay0LoaderTestlogRecordsOpen18736(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "testlog.txt")
	cmd := exec.Command(
		os.Args[0],
		"-test.run=^TestCompleteZeroizeKeepsLoaderGateUntilConfigMarkerDurable10742$",
		"-test.testlogfile="+logPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("re-exec loader test with -test.testlogfile failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read testlog %s: %v", logPath, err)
	}
	const wantSuffix = "/scripts/image/xpf-day0-config"
	for _, line := range strings.Split(string(raw), "\n") {
		op, arg, ok := strings.Cut(line, " ")
		if !ok || op != "open" {
			continue
		}
		arg = strings.TrimSpace(arg)
		if strings.HasSuffix(filepath.ToSlash(arg), wantSuffix) {
			return
		}
	}
	t.Fatalf("testlog %s has no 'open' entry ending in %q — Go's test cache will not content-hash edits to the sourced day-0 loader:\n%s",
		logPath, wantSuffix, string(raw))
}
