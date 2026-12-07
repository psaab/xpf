package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/bootstrapshow"
	"github.com/psaab/xpf/pkg/cli"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/devicemap"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
)

// strandDeviceMapConfig maps ge-0/0/1 onto the PCI slot the live management
// NIC occupies (0000:05:00.0) and maps NOTHING to a management name, so on
// next boot the mgmt NIC is renamed off and no interface carries fxp0 —
// management becomes unreachable (device-map strand, #1956 invariant 1).
const strandDeviceMapConfig = `
system {
    host-name day0-strand;
}
interfaces {
    fxp0 {
        unit 0 { family inet { dhcp; } }
    }
}
chassis {
    device-map {
        unmapped-interface-policy leave-alone;
        interface ge-0/0/1 {
            pci 0000:05:00.0;
        }
    }
}
`

// safeDeviceMapConfig maps a NIC onto fxp0, so management stays reachable.
const safeDeviceMapConfig = `
system {
    host-name day0-safe;
}
interfaces {
    fxp0 {
        unit 0 { family inet { dhcp; } }
    }
}
chassis {
    device-map {
        unmapped-interface-policy leave-alone;
        interface fxp0 {
            pci 0000:05:00.0;
        }
    }
}
`

const allUnboundDeviceMapConfig = `
system {
    host-name day0-unbound;
}
interfaces {
    fxp0 {
        unit 0 { family inet { dhcp; } }
    }
}
chassis {
    device-map {
        unmapped-interface-policy leave-alone;
        interface fxp0 {
            pci 0000:ff:00.0;
        }
    }
}
`

// strandNICs is the injected present-NIC inventory: the mgmt NIC at PCI
// 05:00.0 (currently named fxp0) plus a data NIC at 09:00.0.
func strandNICs() ([]devicemap.PresentNIC, error) {
	return []devicemap.PresentNIC{
		{Name: "fxp0", PCIAddr: "0000:05:00.0"},
		{Name: "enp9s0", PCIAddr: "0000:09:00.0"},
	}, nil
}

func withInjectedNICs(t *testing.T, fn func() ([]devicemap.PresentNIC, error)) {
	t.Helper()
	old := enumeratePresentNICsFn
	enumeratePresentNICsFn = fn
	t.Cleanup(func() { enumeratePresentNICsFn = old })
}

// offTargetNICs is a BUILD/DEPLOY-host inventory whose PCI addresses do NOT
// match any of the day-0 map's identities (the config-drive is built/deployed
// off the target). None of the mapped entries resolve here.
func offTargetNICs() ([]devicemap.PresentNIC, error) {
	return []devicemap.PresentNIC{
		{Name: "eno1", PCIAddr: "0000:aa:00.0"},
		{Name: "eno2", PCIAddr: "0000:bb:00.0"},
	}, nil
}

// TestCheckDeviceMapStrandsManagement pins #4183 (H-8), on-target: the day-0
// check-config helper reports a management-stranding device-map (when the
// mapped NICs are present) so the subcommand can hard-FAIL. RED-on-revert: the
// helper (and its check-config wiring) does not exist, so a strand config
// passes check-config.
func TestCheckDeviceMapStrandsManagement(t *testing.T) {
	withInjectedNICs(t, strandNICs)

	strand := compileText(t, strandDeviceMapConfig)
	reason, offTarget, err := CheckDeviceMapStrandsManagement(strand)
	if err != nil {
		t.Fatalf("CheckDeviceMapStrandsManagement(strand) err = %v, want nil", err)
	}
	if offTarget {
		t.Fatal("mapped NICs ARE present (on-target) — must not be flagged off-target")
	}
	if reason == "" {
		t.Fatal("expected a strand reason for a device-map that leaves no NIC with a management name")
	}

	safe := compileText(t, safeDeviceMapConfig)
	reason, offTarget, err = CheckDeviceMapStrandsManagement(safe)
	if err != nil {
		t.Fatalf("CheckDeviceMapStrandsManagement(safe) err = %v, want nil", err)
	}
	if offTarget || reason != "" {
		t.Fatalf("safe on-target device-map must not strand: reason=%q offTarget=%v", reason, offTarget)
	}

	// A config with no device-map is always safe (positional mode).
	plain := compileText(t, "system { host-name plain; }")
	if reason, offTarget, err := CheckDeviceMapStrandsManagement(plain); err != nil || reason != "" || offTarget {
		t.Fatalf("plain config: reason=%q offTarget=%v err=%v, want empty/false/nil", reason, offTarget, err)
	}
}

// TestCheckDeviceMapStrandsManagementOffTargetSkips pins the #4191-review
// MAJOR fix: `xpfd check-config` is invoked OFF the target hardware by the
// standard day-0 pipeline (config-drive built on the build host, installed
// from the deploy host). There enumeratePresentNICs SUCCEEDS but returns the
// build host's NICs — NONE at the target's mapped PCI addresses — so a naive
// strand check would false-reject a PERFECTLY VALID bare-metal map. When no
// mapped identity resolves, the check must SKIP (offTarget=true, reason="")
// instead of hard-failing. RED-on-revert: without the guard the same
// (valid) config is reported as a strand (reason != "").
func TestCheckDeviceMapStrandsManagementOffTargetSkips(t *testing.T) {
	withInjectedNICs(t, offTargetNICs)

	// A VALID bare-metal map (maps a NIC to fxp0) whose identities are simply
	// absent on the build host. Must be SKIPPED, never false-rejected.
	safe := compileText(t, safeDeviceMapConfig)
	reason, offTarget, err := CheckDeviceMapStrandsManagement(safe)
	if err != nil {
		t.Fatalf("off-target err = %v, want nil", err)
	}
	if !offTarget {
		t.Fatal("off-target (no mapped NIC present) must be reported as offTarget=true")
	}
	if reason != "" {
		t.Fatalf("off-target must NOT false-reject a valid map, got reason=%q", reason)
	}

	// Even a config that WOULD strand on-target must be skipped off-target
	// (its mapped identities are not present here — no basis to judge).
	strand := compileText(t, strandDeviceMapConfig)
	if reason, offTarget, err := CheckDeviceMapStrandsManagement(strand); err != nil || !offTarget || reason != "" {
		t.Fatalf("off-target strand config: reason=%q offTarget=%v err=%v, want empty/true/nil", reason, offTarget, err)
	}
}

// TestCheckDeviceMapStrandsManagementOnTargetAllUnboundFailsClosed10766F4
// distinguishes a target import from build/deploy-host validation. On a
// build/deploy host this map remains an off-target skip; on the target, the
// same all-unbound map must be evaluated and rejected just like bootstrap's
// import preflight.
func TestCheckDeviceMapStrandsManagementOnTargetAllUnboundFailsClosed10766F4(t *testing.T) {
	oldLifelineRecord := lifelineRecordFileForTest
	lifelineRecordFileForTest = filepath.Join(t.TempDir(), "no-lifeline")
	t.Cleanup(func() { lifelineRecordFileForTest = oldLifelineRecord })
	withInjectedNICs(t, offTargetNICs)
	typo := compileText(t, allUnboundDeviceMapConfig)

	reason, offTarget, err := CheckDeviceMapStrandsManagement(typo)
	if err != nil || !offTarget || reason != "" {
		t.Fatalf("build/deploy-host check: reason=%q offTarget=%v err=%v, want empty/true/nil",
			reason, offTarget, err)
	}

	reason, offTarget, err = CheckDeviceMapStrandsManagementOnTarget(typo)
	if err != nil || offTarget || reason == "" {
		t.Fatalf("on-target check: reason=%q offTarget=%v err=%v, want strand rejection",
			reason, offTarget, err)
	}
	if err := (&Daemon{}).deviceMapCommitPreflight(typo, nil); err == nil {
		t.Fatal("bootstrap/import preflight accepted the same all-unbound map")
	}
}

// TestCheckDeviceMapStrandsManagementOnTargetEnumErrorFailsClosed10766F4
// pins the on-target counterpart to bootstrap's #5490 fail-closed behavior.
func TestCheckDeviceMapStrandsManagementOnTargetEnumErrorFailsClosed10766F4(t *testing.T) {
	inventoryErr := errors.New("simulated NIC enumeration failure")
	withInjectedNICs(t, func() ([]devicemap.PresentNIC, error) {
		return nil, inventoryErr
	})
	typo := compileText(t, allUnboundDeviceMapConfig)

	if _, _, err := CheckDeviceMapStrandsManagementOnTarget(typo); !errors.Is(err, inventoryErr) {
		t.Fatalf("on-target check error = %v, want NIC enumeration error", err)
	}
	if err := (&Daemon{}).deviceMapCommitPreflight(typo, nil); err == nil {
		t.Fatal("bootstrap/import preflight accepted a config when NIC enumeration failed")
	}
}

// TestBootstrapFromFileRejectsStrandingDeviceMap pins #4183 (H-8): the day-0
// bootstrap import runs the SAME device-map strand preflight an interactive
// commit runs, and REFUSES to commit a stranding config (staying in the
// lifeline-safe bootstrap state). RED-on-revert: bootstrapFromFile commits
// the stranding config with no error.
func TestBootstrapFromFileRejectsStrandingDeviceMap(t *testing.T) {
	withInjectedNICs(t, strandNICs)

	dir := t.TempDir()
	path := filepath.Join(dir, "xpf.conf")
	if err := os.WriteFile(path, []byte(strandDeviceMapConfig), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := configstore.New(filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{opts: Options{ConfigFile: path}, store: s}

	if err := d.bootstrapFromFile(); err == nil {
		t.Fatal("bootstrapFromFile(stranding device-map) = nil, want preflight rejection")
	} else if !strings.Contains(err.Error(), "preflight") && !strings.Contains(err.Error(), "strand") {
		t.Fatalf("bootstrapFromFile error = %v, want device-map preflight/strand rejection", err)
	}
	if d.store.ActiveConfig() != nil {
		t.Fatal("a rejected bootstrap config must NOT be committed (store must have no active config)")
	}
}

// TestBootstrapFromFileCommitsSafeDeviceMap guards against over-gating: a
// safe (non-stranding) device-map config still bootstraps and commits.
func TestBootstrapFromFileCommitsSafeDeviceMap(t *testing.T) {
	withInjectedNICs(t, strandNICs)

	dir := t.TempDir()
	path := filepath.Join(dir, "xpf.conf")
	if err := os.WriteFile(path, []byte(safeDeviceMapConfig), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := configstore.New(filepath.Join(dir, "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{opts: Options{ConfigFile: path}, store: s}

	if err := d.bootstrapFromFile(); err != nil {
		t.Fatalf("bootstrapFromFile(safe device-map) = %v, want nil", err)
	}
	if d.store.ActiveConfig() == nil {
		t.Fatal("a safe bootstrap config must be committed")
	}
}

// TestParseNodeIDFileContent pins #4185 (H-12): the daemon's node-id file
// parser enforces the SAME strict 0|1 contract every other consumer uses.
// RED-on-revert: the historical fmt.Sscanf("%d") accepted "1garbage" (as 1)
// and any integer.
func TestParseNodeIDFileContent(t *testing.T) {
	cases := []struct {
		in     string
		wantN  int
		wantOk bool
	}{
		{"0", 0, true},
		{"1", 1, true},
		{" 1 \n", 1, true},
		{"1garbage", 0, false}, // Sscanf accepted this as 1
		{"2", 0, false},        // out of range
		{"-1", 0, false},       // standalone sentinel is not a valid file value
		{"", 0, false},
		{"abc", 0, false},
		{"0x1", 0, false},
	}
	for _, c := range cases {
		gotN, gotOk := parseNodeIDFileContent(c.in)
		if gotN != c.wantN || gotOk != c.wantOk {
			t.Errorf("parseNodeIDFileContent(%q) = (%d,%v), want (%d,%v)",
				c.in, gotN, gotOk, c.wantN, c.wantOk)
		}
	}
}

// TestRecordBootstrapImport pins #4184 (H-11): a failed day-0 import is
// recorded for /health AND emits a BOOTSTRAP_IMPORT_FAILED event, while the
// expected factory no-config state is recorded but NOT marked failed and
// emits no event. RED-on-revert: neither the snapshot nor the event exists.
func TestRecordBootstrapImport(t *testing.T) {
	d := &Daemon{eventBuf: logging.NewEventBuffer(16)}

	d.recordBootstrapImport(bootstrapImportFailed, "commit: parse error")
	snap := d.BootstrapImportSnapshot()
	if snap.Status != bootstrapImportFailed || !snap.Failed {
		t.Fatalf("snapshot = %+v, want status=import-failed failed=true", snap)
	}
	if snap.Error != "commit: parse error" {
		t.Errorf("snapshot error = %q, want the recorded detail", snap.Error)
	}
	if snap.UnixSec == 0 {
		t.Error("snapshot UnixSec must be stamped")
	}
	var sawEvent bool
	for _, e := range d.eventBuf.Latest(16) {
		if e.Type == "BOOTSTRAP_IMPORT_FAILED" && e.Reason == "commit: parse error" {
			sawEvent = true
		}
	}
	if !sawEvent {
		t.Error("a failed import must emit a BOOTSTRAP_IMPORT_FAILED event")
	}

	// The factory no-config state: recorded, not failed, no event.
	d2 := &Daemon{eventBuf: logging.NewEventBuffer(16)}
	d2.recordBootstrapImport(bootstrapImportNoConfig, "")
	snap2 := d2.BootstrapImportSnapshot()
	if snap2.Status != bootstrapImportNoConfig || snap2.Failed {
		t.Fatalf("no-config snapshot = %+v, want status=no-config failed=false", snap2)
	}
	if len(d2.eventBuf.Latest(16)) != 0 {
		t.Error("the factory no-config state must NOT emit an event")
	}
}

// TestLoadAndBootstrapFailClosedRecordsFailure_19415 drives real Store.Load +
// loadAndBootstrapConfig through every fail-closed DB load path (#1960
// unhealed ErrConfigCompile, #9884 expired-confirm healed ErrConfigCompile,
// #10297 ErrConfigAbsentWithHistory), the #12155 durable first-commit rollback
// teardown debt restart limb (FirstCommitTeardownOwed && ActiveConfig != nil),
// plus genuine factory-boot and normal DB-load positive controls — and asserts
// live-daemon wiring end-to-end across REST /health (d.apiServerConfig),
// console CLI (SetBootstrapImportFn + ExecForTest), and gRPC ShowText
// (d.grpcServerConfig).
//
// RED-on-revert: without explicit fail-closed recording branches before the
// ActiveConfig() != nil / no-config fallback arms in loadAndBootstrapConfig,
// unhealed compile-fail and absent-with-history record `no-config`
// (Failed=false, rendered as "factory boot — expected, not a failure"),
// #9884-healed compile-fail records `loaded-from-db` (Failed=false), and
// reverting `!firstCommitTeardownOwed &&` causes a reloaded committed=0 empty
// active DB with pending first-commit teardown debt to record `loaded-from-db`.
func TestLoadAndBootstrapFailClosedRecordsFailure_19415(t *testing.T) {
	prevFactoryResetPath := configstore.FactoryResetPendingPath
	prevResetHandoffPath := configstore.ResetHandoffPath
	isoRoot := t.TempDir()
	configstore.FactoryResetPendingPath = filepath.Join(isoRoot, configstore.FactoryResetPendingBase)
	configstore.ResetHandoffPath = filepath.Join(isoRoot, ".reset-handoff")
	t.Cleanup(func() {
		configstore.FactoryResetPendingPath = prevFactoryResetPath
		configstore.ResetHandoffPath = prevResetHandoffPath
	})
	prevNodeID := hasNodeIDFileFn
	hasNodeIDFileFn = func() bool { return false }
	t.Cleanup(func() { hasNodeIDFileFn = prevNodeID })

	assertHasFailedEvent := func(t *testing.T, buf *logging.EventBuffer, wantSubstr string) {
		t.Helper()
		for _, e := range buf.Latest(16) {
			if e.Type == "BOOTSTRAP_IMPORT_FAILED" && strings.Contains(e.Reason, wantSubstr) {
				return
			}
		}
		t.Fatalf("events = %+v; want BOOTSTRAP_IMPORT_FAILED containing %q", buf.Latest(16), wantSubstr)
	}

	assertLiveSurfaces := func(t *testing.T, d *Daemon, st *configstore.Store, wantStatus string, wantFailed bool, wantRedactedSubstrs ...string) string {
		t.Helper()

		// 1. REST /health via production d.apiServerConfig + HTTPHandlerForTest.
		apiCfg := d.apiServerConfig(d.eventBuf)
		apiCfg.Addr = "127.0.0.1:0"
		apiSrv := api.NewServer(apiCfg)
		srvCtx, srvCancel := context.WithCancel(context.Background())
		if err := apiSrv.Start(srvCtx); err != nil {
			srvCancel()
			t.Fatalf("apiSrv.Start: %v", err)
		}
		defer func() {
			srvCancel()
			apiSrv.Wait()
		}()
		handler := apiSrv.HTTPHandlerForTest()
		if handler == nil {
			t.Fatal("apiSrv.HTTPHandlerForTest() returned nil")
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/health", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("/health HTTP status = %d, want 200; body: %s", rr.Code, rr.Body.String())
		}
		var env api.Response
		if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode /health JSON: %v; body: %s", err, rr.Body.String())
		}
		data, ok := env.Data.(map[string]any)
		if !ok {
			t.Fatalf("/health data = %T, want map", env.Data)
		}
		if got, _ := data["bootstrap_import_status"].(string); got != wantStatus {
			t.Errorf("/health bootstrap_import_status = %q, want %q", got, wantStatus)
		}
		if got, _ := data["bootstrap_import_failed"].(bool); got != wantFailed {
			t.Errorf("/health bootstrap_import_failed = %v, want %v", got, wantFailed)
		}
		if ts, _ := data["bootstrap_import_unix"].(float64); ts <= 0 {
			t.Errorf("/health bootstrap_import_unix = %v, want > 0", data["bootstrap_import_unix"])
		}
		if _, present := data["bootstrap_import_error"]; present {
			t.Error("/health must omit bootstrap_import_error (#5031)")
		}
		if snapErr := d.BootstrapImportSnapshot().Error; snapErr != "" {
			if strings.Contains(rr.Body.String(), snapErr) {
				t.Errorf("/health leaked raw bootstrap error %q in body: %s", snapErr, rr.Body.String())
			}
		}
		for _, sub := range wantRedactedSubstrs {
			if sub != "" && strings.Contains(rr.Body.String(), sub) {
				t.Errorf("/health leaked sensitive detail %q (#5031) in body: %s", sub, rr.Body.String())
			}
		}

		// 2. Console CLI via cli.New + SetBootstrapImportFn(d.bootstrapShowSnapshot) + ExecForTest.
		shell := cli.New(st, nil, nil, nil, nil, nil, nil, nil, nil, nil)
		shell.SetBootstrapImportFn(d.bootstrapShowSnapshot)
		var cliErr error
		cliOut := captureStdout17323(t, func() {
			cliErr = shell.ExecForTest("show system bootstrap-import")
		})
		if cliErr != nil {
			t.Fatalf("console ExecForTest(show system bootstrap-import): %v", cliErr)
		}

		// 3. gRPC ShowText via grpcapi.NewServer + d.grpcServerConfig.
		grpcSrv := grpcapi.NewServer("", d.grpcServerConfig(d.eventBuf, nil))
		grpcResp, err := grpcSrv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "bootstrap-import"})
		if err != nil {
			t.Fatalf("gRPC ShowText(bootstrap-import): %v", err)
		}
		grpcOut := grpcResp.GetOutput()
		if grpcOut != cliOut {
			t.Fatalf("gRPC ShowText diverged from console CLI\n--- cli ---\n%s\n--- grpc ---\n%s", cliOut, grpcOut)
		}
		var sharedBuf bytes.Buffer
		bootstrapshow.Render(&sharedBuf, d.bootstrapShowSnapshot())
		if cliOut != sharedBuf.String() {
			t.Fatalf("console CLI diverged from bootstrapshow.Render\n--- cli ---\n%s\n--- shared ---\n%s", cliOut, sharedBuf.String())
		}
		return cliOut
	}

	t.Run("ErrConfigCompile_unhealed", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := seedCompileFailedDB19261(t, dir)
		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want true/nil/true",
				failClosed, err, d.inBootstrap())
		}
		if st.ActiveConfig() != nil {
			t.Fatalf("ActiveConfig() = %v; want nil for unhealed compile failure", st.ActiveConfig())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportDBCompileFailed || !snap.Failed {
			t.Fatalf("snapshot = %+v; want status=%q failed=true", snap, bootstrapImportDBCompileFailed)
		}
		if snap.Error == "" || snap.UnixSec == 0 {
			t.Fatalf("snapshot = %+v; want non-empty Error and non-zero UnixSec", snap)
		}
		assertHasFailedEvent(t, d.eventBuf, "does not compile")

		rendered := assertLiveSurfaces(t, d, st, bootstrapImportDBCompileFailed, true, "badgroup19261", "does not compile")
		if strings.Contains(rendered, "factory boot") || strings.Contains(rendered, "expected, not a failure") {
			t.Fatalf("compile-failed boot must NEVER render as factory boot:\n%s", rendered)
		}
		if !strings.Contains(rendered, "lifeline-safe fail-closed bootstrap state") ||
			!strings.Contains(rendered, "badgroup19261") {
			t.Fatalf("compile-failed boot must render fail-closed remediation and real error detail:\n%s", rendered)
		}
	})

	t.Run("ErrConfigCompile_9884_healed_expired_confirm", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xpf.conf")
		seed := newConfigStore(t, cfgPath)
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride("system { host-name base-9884-19415; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride("system { host-name pending-9884-19415; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.CommitConfirmed(10); err != nil {
			t.Fatal(err)
		}
		seed.ExitConfigure()
		seed.CancelConfirmTimerForTesting()

		brokenTree, perrs := config.NewParser("apply-groups badgroup19415;\nsystem {\n  host-name broken-19415;\n}\n").Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse broken tree: %v", perrs[0])
		}
		if _, cerr := config.CompileConfigLenient(brokenTree); cerr == nil {
			t.Fatal("premise broken: fixture must fail lenient compile")
		}
		db, err := configstore.NewDB(filepath.Join(dir, ".configdb"))
		if err != nil {
			t.Fatal(err)
		}
		db.SetWriterVersion("test-19415")
		if err := db.WriteActive(brokenTree); err != nil {
			t.Fatal(err)
		}
		diskBroken, err := db.ReadActive()
		if err != nil || diskBroken == nil {
			t.Fatalf("ReadActive: tree=%v err=%v", diskBroken, err)
		}
		sum := sha256.Sum256([]byte(diskBroken.Format()))
		guardedHashJSON, _ := json.Marshal(hex.EncodeToString(sum[:]))
		deadlineJSON, _ := json.Marshal(time.Now().Add(-2 * time.Minute))
		rewriteConfirmRecord19261(t, cfgPath, func(rec map[string]json.RawMessage) {
			rec["deadline"] = deadlineJSON
			rec["guarded_hash"] = guardedHashJSON
		})

		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want true/nil/true",
				failClosed, err, d.inBootstrap())
		}
		// #9884 expired recovery healed ActiveConfig() to base-9884-19415 while
		// returning ErrConfigCompile so boot stays fail-closed in bootstrap mode.
		if st.ActiveConfig() == nil || st.ActiveConfig().System.HostName != "base-9884-19415" {
			t.Fatalf("premise broken: expected #9884 expired recovery to heal ActiveConfig to base-9884-19415, got %v",
				st.ActiveConfig())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportDBCompileFailed || !snap.Failed {
			t.Fatalf("snapshot = %+v; want status=%q failed=true (NOT loaded-from-db or no-config)",
				snap, bootstrapImportDBCompileFailed)
		}
		if !strings.Contains(snap.Error, "expired commit-confirmed rollback") {
			t.Fatalf("snapshot error = %q; want mention of expired commit-confirmed rollback", snap.Error)
		}
		assertHasFailedEvent(t, d.eventBuf, "expired commit-confirmed rollback")

		rendered := assertLiveSurfaces(t, d, st, bootstrapImportDBCompileFailed, true, "badgroup19415", "expired commit-confirmed rollback")
		if strings.Contains(rendered, "factory boot") || strings.Contains(rendered, "no file import was attempted") {
			t.Fatalf("#9884 healed fail-closed boot must NOT render as loaded-from-db or factory boot:\n%s", rendered)
		}
		if !strings.Contains(rendered, "lifeline-safe fail-closed bootstrap state") ||
			!strings.Contains(rendered, "expired commit-confirmed rollback") {
			t.Fatalf("#9884 healed fail-closed boot must render fail-closed remediation and detail:\n%s", rendered)
		}
	})

	t.Run("ErrConfigAbsentWithHistory", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath, _ := seedAbsentActiveWithHistory19261(t, dir)
		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want true/nil/true",
				failClosed, err, d.inBootstrap())
		}
		if st.ActiveConfig() != nil {
			t.Fatalf("ActiveConfig() = %v; want nil for absent active DB", st.ActiveConfig())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportDBAbsentWithHistory || !snap.Failed {
			t.Fatalf("snapshot = %+v; want status=%q failed=true (NOT no-config)",
				snap, bootstrapImportDBAbsentWithHistory)
		}
		if snap.Error == "" || snap.UnixSec == 0 {
			t.Fatalf("snapshot = %+v; want non-empty Error and non-zero UnixSec", snap)
		}
		assertHasFailedEvent(t, d.eventBuf, "absent")

		rendered := assertLiveSurfaces(t, d, st, bootstrapImportDBAbsentWithHistory, true, "rollback history survives")
		if strings.Contains(rendered, "factory boot") || strings.Contains(rendered, "expected, not a failure") {
			t.Fatalf("absent-active-with-history boot must NEVER render as factory boot:\n%s", rendered)
		}
		if !strings.Contains(rendered, "lifeline-safe fail-closed bootstrap state") ||
			!strings.Contains(rendered, snap.Error) {
			t.Fatalf("absent-active-with-history boot must render fail-closed remediation and detail:\n%s", rendered)
		}
	})

	// RED-on-revert for `!firstCommitTeardownOwed &&` in daemon_run_bringup.go:
	// After an expired first commit-confirmed window writes a committed=0 empty
	// active.json + durable first-commit-teardown.json (#12155), a restart
	// before teardown converges reloads ActiveConfig() != nil alongside
	// FirstCommitTeardownOwed() == true and EverCommitted() == false. Without
	// the `!firstCommitTeardownOwed` guard, loadAndBootstrapConfig falls into
	// `ActiveConfig() != nil` and falsely records `loaded-from-db`.
	t.Run("firstCommitTeardownOwed_with_reloaded_empty_active", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "xpf.conf")
		seed := newConfigStore(t, cfgPath)
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.SetFromInput("system host-name first-ever-19415"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.CommitConfirmed(10); err != nil {
			t.Fatalf("CommitConfirmed: %v", err)
		}
		seed.ExitConfigure()
		seed.CancelConfirmTimerForTesting()

		deadlineJSON, _ := json.Marshal(time.Now().Add(-time.Hour))
		rewriteConfirmRecord19261(t, cfgPath, func(rec map[string]json.RawMessage) {
			rec["deadline"] = deadlineJSON
		})

		// First boot recovers the expired FIRST window, writing committed=0
		// empty active.json + durable first-commit-teardown.json, then exits
		// before teardown converges.
		firstRecovery := newConfigStore(t, cfgPath)
		if err := firstRecovery.Load(); err != nil {
			t.Fatalf("first recovery Load: %v", err)
		}
		if !firstRecovery.FirstCommitTeardownOwed() {
			t.Fatal("premise broken: first recovery did not persist FirstCommitTeardownOwed")
		}

		// Second boot reloads committed=0 empty active.json (ActiveConfig!=nil)
		// while durable teardown debt is still owed.
		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || !failClosed || !d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want true/nil/true",
				failClosed, err, d.inBootstrap())
		}
		if !st.FirstCommitTeardownOwed() || st.ActiveConfig() == nil || st.EverCommitted() {
			t.Fatalf("premise broken: owed=%v active=%v everCommitted=%v; want true/non-nil/false",
				st.FirstCommitTeardownOwed(), st.ActiveConfig() != nil, st.EverCommitted())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportNoConfig || snap.Failed {
			t.Fatalf("first-commit-teardown-owed snapshot = %+v; want status=no-config failed=false (NOT loaded-from-db)", snap)
		}
		if len(d.eventBuf.Latest(16)) != 0 {
			t.Fatalf("first-commit-teardown-owed boot must not emit BOOTSTRAP_IMPORT_FAILED, got %+v", d.eventBuf.Latest(16))
		}
		rendered := assertLiveSurfaces(t, d, st, bootstrapImportNoConfig, false)
		if strings.Contains(rendered, "loaded-from-db") {
			t.Fatalf("first-commit-teardown-owed boot must not render loaded-from-db:\n%s", rendered)
		}
	})

	t.Run("positive_control_genuine_factory_boot", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "xpf.conf")
		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || failClosed || !d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want false/nil/true",
				failClosed, err, d.inBootstrap())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportNoConfig || snap.Failed {
			t.Fatalf("factory boot snapshot = %+v; want status=no-config failed=false", snap)
		}
		if len(d.eventBuf.Latest(16)) != 0 {
			t.Fatalf("factory boot must not emit events, got %+v", d.eventBuf.Latest(16))
		}
		rendered := assertLiveSurfaces(t, d, st, bootstrapImportNoConfig, false)
		if !strings.Contains(rendered, "factory boot") {
			t.Fatalf("factory boot must render factory boot explanation:\n%s", rendered)
		}
	})

	t.Run("positive_control_normal_db_load", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "xpf.conf")
		seed := newConfigStore(t, cfgPath)
		if err := seed.EnterConfigure(); err != nil {
			t.Fatal(err)
		}
		if err := seed.LoadOverride("system { host-name normal-db-19415; }"); err != nil {
			t.Fatal(err)
		}
		if _, err := seed.Commit(); err != nil {
			t.Fatal(err)
		}
		seed.ExitConfigure()

		st := newConfigStore(t, cfgPath)
		d := &Daemon{
			store:    st,
			opts:     Options{ConfigFile: cfgPath},
			eventBuf: logging.NewEventBuffer(16),
		}
		failClosed, err := d.loadAndBootstrapConfig()
		if err != nil || failClosed || d.inBootstrap() {
			t.Fatalf("loadAndBootstrapConfig() = (failClosed=%v, err=%v), inBootstrap=%v; want false/nil/false",
				failClosed, err, d.inBootstrap())
		}
		snap := d.BootstrapImportSnapshot()
		if snap.Status != bootstrapImportLoadedDB || snap.Failed {
			t.Fatalf("normal DB boot snapshot = %+v; want status=loaded-from-db failed=false", snap)
		}
		if len(d.eventBuf.Latest(16)) != 0 {
			t.Fatalf("normal DB boot must not emit events, got %+v", d.eventBuf.Latest(16))
		}
		rendered := assertLiveSurfaces(t, d, st, bootstrapImportLoadedDB, false)
		if strings.Contains(rendered, "lifeline-safe") {
			t.Fatalf("normal DB boot must not render failure remediation:\n%s", rendered)
		}
	})
}

// compileText compiles a hierarchical config text the way bootstrap does,
// for the strand-check unit tests.
func compileText(t *testing.T, text string) *config.Config {
	t.Helper()
	tree, errs := config.NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs[0])
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cfg
}
