package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/networkd"
)

func leaveAloneMapCfg19414() *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			DeviceMap: &config.DeviceMapConfig{
				Entries:        []config.DeviceMapEntry{{LogicalName: "ge-0/0/3", PCIAddr: "0000:09:00.0"}},
				UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
			},
		},
	}
}

// isolateBootNamingAndLifeline19414 redirects both lifelineRecordFileForTest
// and bootNamingModeMarkerPath to per-test temp paths and restores both on
// cleanup so no test reads or leaks host/cross-test state.
func isolateBootNamingAndLifeline19414(t *testing.T) (markerPath string) {
	t.Helper()
	origLifeline := lifelineRecordFileForTest
	lifelineRecordFileForTest = filepath.Join(t.TempDir(), "no-lifeline")
	origMarker := bootNamingModeMarkerPath
	markerPath = filepath.Join(t.TempDir(), "naming-mode")
	bootNamingModeMarkerPath = markerPath
	t.Cleanup(func() {
		lifelineRecordFileForTest = origLifeline
		bootNamingModeMarkerPath = origMarker
	})
	return markerPath
}

// TestDeviceMapFirstCommitOnPositionalBoxSkipsLiveTeardown_19414 proves that a
// box which booted under positional naming does not live-rename any
// positionally-named NIC (configured data ports, HA control link em0, or ports
// removed in a commit-confirmed candidate) on its first device-map commit OR
// on subsequent pre-reboot commits, so commit-confirmed rollback finds every
// interface still under its positional name (#19414).
func TestDeviceMapFirstCommitOnPositionalBoxSkipsLiveTeardown_19414(t *testing.T) {
	dir := withTempLinkDir(t)
	markerPath := isolateBootNamingAndLifeline19414(t)
	installFakeNetworkctl(t)

	// Stub nftables so applyConfigLocked runs hermetically.
	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	// Stub positional startup naming so setupInterfaceNaming executes the real
	// positional branch and records /run/xpf/naming-mode=positional.
	savedPos := enumerateAndRenameInterfacesFn
	savedMapped := enumerateAndRenameMappedFn
	posCalls := 0
	enumerateAndRenameInterfacesFn = func(int, bool, int, bool, []string) error {
		posCalls++
		return nil
	}
	enumerateAndRenameMappedFn = func(*config.DeviceMapConfig, *config.Config, map[string]bool) error {
		t.Fatal("device-map naming must not run on a positional boot")
		return nil
	}
	t.Cleanup(func() {
		enumerateAndRenameInterfacesFn = savedPos
		enumerateAndRenameMappedFn = savedMapped
	})

	// Seed positional .link + .network markers written by positional boot + networkd.
	for _, tc := range []struct{ logical, orig string }{
		{"fxp0", "enp5s0"},
		{"em0", "enp6s0"},
		{"ge-0-0-0", "enp7s0"},
		{"ge-0-0-1", "enp8s0"},
		{"ge-0-0-2", "enp9s0"},
		{"ge-0-0-3", "enp10s0"},
	} {
		if _, err := writeLinkFile(tc.logical, tc.orig); err != nil {
			t.Fatalf("seed %s .link: %v", tc.logical, err)
		}
		netPath := filepath.Join(dir, linkPrefix+tc.logical+".network")
		if err := os.WriteFile(netPath, []byte("[Match]\nName="+tc.logical+"\n"), 0o644); err != nil {
			t.Fatalf("seed %s .network: %v", tc.logical, err)
		}
	}

	var renames []string
	savedRestore := teardownRestoreTargetFn
	savedRename := renameInterfaceFn
	savedReload := networkctlReloadFn
	teardownRestoreTargetFn = func(target string) (string, bool) {
		return "enp-restored-" + target, true
	}
	renameInterfaceFn = func(from, to string) error {
		renames = append(renames, from+"->"+to)
		return nil
	}
	networkctlReloadFn = func() error { return nil }
	t.Cleanup(func() {
		teardownRestoreTargetFn = savedRestore
		renameInterfaceFn = savedRename
		networkctlReloadFn = savedReload
	})

	lc := &leaseTracingLinkController{}
	d := twoMemberRethDaemon(t, lc)
	d.opts.NoDataplane = false

	// Run real setupInterfaceNaming in positional mode (ActiveConfig has no device-map).
	if err := d.setupInterfaceNaming(); err != nil {
		t.Fatalf("setupInterfaceNaming: %v", err)
	}
	if posCalls != 1 {
		t.Fatalf("positional naming calls = %d, want 1", posCalls)
	}
	if data, err := os.ReadFile(markerPath); err != nil || strings.TrimSpace(string(data)) != bootNamingModePositional {
		t.Fatalf("boot naming mode marker = (%q, %v), want %q", strings.TrimSpace(string(data)), err, bootNamingModePositional)
	}

	// Commit 1 (e.g. commit confirmed 5): first partial device-map mapping only
	// ge-0/0/3, leaving ge-0/0/0 and HA control link em0 configured-but-unmapped,
	// and dropping ge-0/0/1 from interfaces. Keep d.networkd nil so every
	// positional .link stays on disk across Commit 1 -> Commit 2, proving
	// Commit 2 also sees all positional markers and still performs zero renames.
	firstMapCfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				NodeID:           0,
				ControlInterface: "em0",
			},
			DeviceMap: &config.DeviceMapConfig{
				Entries:        []config.DeviceMapEntry{{LogicalName: "ge-0/0/3", PCIAddr: "0000:0a:00.0"}},
				UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0":     {Name: "fxp0"},
				"em0":      {Name: "em0"},
				"ge-0/0/0": {Name: "ge-0/0/0"},
				"ge-0/0/3": {Name: "ge-0/0/3"},
			},
		},
	}
	if err := d.applyConfigLocked(context.Background(), firstMapCfg); err != nil {
		t.Fatalf("first device-map apply failed: %v", err)
	}
	if len(renames) != 0 {
		t.Fatalf("first device-map commit on a positionally-named box must NOT live-rename any NIC; got %v", renames)
	}

	// Commit 2 (still before reboot, e.g. editing/confirming): must STILL not
	// live-rename any positional NIC.
	secondMapCfg := *firstMapCfg
	secondMapCfg.Chassis.DeviceMap = &config.DeviceMapConfig{
		Entries: []config.DeviceMapEntry{
			{LogicalName: "ge-0/0/3", PCIAddr: "0000:0a:00.0"},
			{LogicalName: "ge-0/0/4", PCIAddr: "0000:0b:00.0"},
		},
		UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
	}
	if err := d.applyConfigLocked(context.Background(), &secondMapCfg); err != nil {
		t.Fatalf("second pre-reboot device-map apply failed: %v", err)
	}
	if len(renames) != 0 {
		t.Fatalf("pre-reboot follow-up device-map commit must NOT live-rename positional NICs; got %v", renames)
	}

	// Simulated commit-confirmed rollback back to the positional config (no
	// device-map, ge-0/0/0, ge-0/0/1, em0 configured): must succeed with zero
	// live renames.
	rollbackPositionalCfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				NodeID:           0,
				ControlInterface: "em0",
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0":     {Name: "fxp0"},
				"em0":      {Name: "em0"},
				"ge-0/0/0": {Name: "ge-0/0/0"},
				"ge-0/0/1": {Name: "ge-0/0/1"},
			},
		},
	}
	if err := d.applyConfigLocked(context.Background(), rollbackPositionalCfg); err != nil {
		t.Fatalf("rollback to positional config failed: %v", err)
	}
	if len(renames) != 0 {
		t.Fatalf("rollback after first device-map commit observed unexpected renames: %v", renames)
	}
	for _, name := range []string{"fxp0", "em0", "ge-0-0-0", "ge-0-0-1", "ge-0-0-2", "ge-0-0-3"} {
		for _, suffix := range []string{".link", ".network"} {
			if _, err := os.Stat(filepath.Join(dir, linkPrefix+name+suffix)); err != nil {
				t.Fatalf("positional marker %s%s was unexpectedly removed: %v", name, suffix, err)
			}
		}
	}
}

// TestDeviceMapRestartBeforeRebootPreservesPositionalMode_19414 proves Seat 1
// finding #1: if xpfd restarts (crash/upgrade/systemctl restart) AFTER a first
// partial device-map commit (e.g. during a commit-confirmed window) BEFORE the
// host reboots, /run/xpf/naming-mode == "positional" suppresses
// enumerateAndRenameMapped mid-boot and keeps live teardown suppressed so
// commit-confirmed rollback still works. Once the host actually reboots
// (tmpfs clears /run/xpf/naming-mode), startup runs mapped naming and records
// "mapped".
func TestDeviceMapRestartBeforeRebootPreservesPositionalMode_19414(t *testing.T) {
	dir := withTempLinkDir(t)
	markerPath := isolateBootNamingAndLifeline19414(t)
	installFakeNetworkctl(t)

	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	savedPos, savedMapped := enumerateAndRenameInterfacesFn, enumerateAndRenameMappedFn
	savedRestore, savedRename, savedReload := teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn
	t.Cleanup(func() {
		enumerateAndRenameInterfacesFn, enumerateAndRenameMappedFn = savedPos, savedMapped
		teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn = savedRestore, savedRename, savedReload
	})

	posCalls, mappedCalls := 0, 0
	enumerateAndRenameInterfacesFn = func(int, bool, int, bool, []string) error {
		posCalls++
		return nil
	}
	enumerateAndRenameMappedFn = func(*config.DeviceMapConfig, *config.Config, map[string]bool) error {
		mappedCalls++
		return nil
	}
	var liveRenames []string
	teardownRestoreTargetFn = func(target string) (string, bool) { return "enp-orig-" + target, true }
	renameInterfaceFn = func(from, to string) error {
		liveRenames = append(liveRenames, from+"->"+to)
		return nil
	}
	networkctlReloadFn = func() error { return nil }

	for _, name := range []string{"em0", "ge-0-0-0", "ge-0-0-1"} {
		seedUnmappedMarkers(t, dir, name)
	}

	// Process 1: boots positionally (empty store -> no device-map).
	dbPath := filepath.Join(t.TempDir(), "config.db")
	store1 := newConfigStore(t, dbPath)
	d1 := twoMemberRethDaemon(t, &leaseTracingLinkController{})
	d1.store = store1
	d1.opts.NoDataplane = false
	if err := d1.setupInterfaceNaming(); err != nil {
		t.Fatalf("boot 1 setupInterfaceNaming: %v", err)
	}
	if posCalls != 1 || mappedCalls != 0 {
		t.Fatalf("boot 1 calls = (pos=%d mapped=%d), want (1, 0)", posCalls, mappedCalls)
	}
	if readBootNamingMode() != bootNamingModePositional {
		t.Fatalf("marker after positional boot = %q, want %q", readBootNamingMode(), bootNamingModePositional)
	}

	// Commit a first partial device-map into the config store (persisted active
	// config now has DeviceMap.Active() == true).
	if err := store1.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store1.LoadOverride(`
chassis {
    device-map {
        interface ge-0/0/3 {
            pci 0000:09:00.0;
        }
        unmapped-interface-policy leave-alone;
    }
}
interfaces {
    ge-0/0/0 { unit 0; }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store1.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Process 2: xpfd restarts BEFORE host reboot (marker still "positional").
	d2 := twoMemberRethDaemon(t, &leaseTracingLinkController{})
	d2.store = store1
	d2.opts.NoDataplane = false
	if err := d2.setupInterfaceNaming(); err != nil {
		t.Fatalf("restart setupInterfaceNaming: %v", err)
	}
	if mappedCalls != 0 {
		t.Fatalf("xpfd restart before host reboot must NOT call enumerateAndRenameMapped; got %d call(s)", mappedCalls)
	}
	if d2.deviceMapNamingConverged.Load() {
		t.Fatal("restarted daemon before reboot must keep deviceMapNamingConverged=false")
	}
	if readBootNamingMode() != bootNamingModePositional {
		t.Fatalf("marker after pre-reboot restart = %q, want %q", readBootNamingMode(), bootNamingModePositional)
	}
	if err := d2.applyConfigLocked(context.Background(), store1.ActiveConfig()); err != nil {
		t.Fatalf("restarted applyConfigLocked: %v", err)
	}
	if len(liveRenames) != 0 {
		t.Fatalf("restarted pre-reboot apply must NOT live-rename positional NICs; got %v", liveRenames)
	}
	for _, name := range []string{"em0", "ge-0-0-0", "ge-0-0-1"} {
		if _, err := os.Stat(filepath.Join(dir, linkPrefix+name+".link")); err != nil {
			t.Fatalf("positional marker %s.link was scrubbed across pre-reboot restart: %v", name, err)
		}
	}

	// Process 3: real host reboot (tmpfs clears /run/xpf/naming-mode).
	if err := os.Remove(markerPath); err != nil {
		t.Fatalf("simulate reboot clearing tmpfs marker: %v", err)
	}
	d3 := twoMemberRethDaemon(t, &leaseTracingLinkController{})
	d3.store = store1
	d3.opts.NoDataplane = false
	if err := d3.setupInterfaceNaming(); err != nil {
		t.Fatalf("post-reboot setupInterfaceNaming: %v", err)
	}
	if mappedCalls != 1 {
		t.Fatalf("post-reboot setupInterfaceNaming must call enumerateAndRenameMapped once; got %d", mappedCalls)
	}
	if !d3.deviceMapNamingConverged.Load() {
		t.Fatal("post-reboot converged mapped naming must set deviceMapNamingConverged=true")
	}
	if readBootNamingMode() != bootNamingModeMapped {
		t.Fatalf("marker after post-reboot mapped boot = %q, want %q", readBootNamingMode(), bootNamingModeMapped)
	}
}

// TestDeviceMapNamingFailureSuppressesLiveTeardownFailClosed_19414 proves Seat 1
// finding #2: if enumerateAndRenameMapped fails or hits a #5490 strand refusal
// during setupInterfaceNaming() OR runBootstrapExitStartup(), the daemon fails
// closed (deviceMapNamingConverged stays false) and suppresses live
// teardownUnmappedManaged on the subsequent applyConfigLocked.
func TestDeviceMapNamingFailureSuppressesLiveTeardownFailClosed_19414(t *testing.T) {
	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	runCase := func(t *testing.T, viaBootstrapExit bool) {
		dir := withTempLinkDir(t)
		isolateBootNamingAndLifeline19414(t)
		installFakeNetworkctl(t)

		linkPath, netPath := seedUnmappedMarkers(t, dir, "ge-0-0-9")

		savedMapped := enumerateAndRenameMappedFn
		savedRestore, savedRename, savedReload := teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn
		t.Cleanup(func() {
			enumerateAndRenameMappedFn = savedMapped
			teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn = savedRestore, savedRename, savedReload
		})

		mappedErr := errors.New("device-map boot rename refused (fail-closed, #5490)")
		enumerateAndRenameMappedFn = func(*config.DeviceMapConfig, *config.Config, map[string]bool) error {
			return mappedErr
		}
		renameCalls := 0
		teardownRestoreTargetFn = func(target string) (string, bool) { return "enp99s0", true }
		renameInterfaceFn = func(from, to string) error {
			renameCalls++
			return nil
		}
		networkctlReloadFn = func() error { return nil }

		d := twoMemberRethDaemon(t, &leaseTracingLinkController{})
		d.opts.NoDataplane = false

		cfg := leaveAloneMapCfg19414()
		if viaBootstrapExit {
			if err := d.applyStartupNamingForConfig(cfg); !errors.Is(err, mappedErr) {
				t.Fatalf("applyStartupNamingForConfig err = %v, want %v", err, mappedErr)
			}
		} else {
			if err := d.store.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := d.store.LoadOverride(`
chassis {
    device-map {
        interface ge-0/0/3 { pci 0000:09:00.0; }
        unmapped-interface-policy leave-alone;
    }
}
`); err != nil {
				t.Fatalf("LoadOverride: %v", err)
			}
			if _, err := d.store.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := d.setupInterfaceNaming(); err != nil {
				t.Fatalf("setupInterfaceNaming warn-and-continue returned err=%v", err)
			}
			cfg = d.store.ActiveConfig()
		}

		if d.deviceMapNamingConverged.Load() {
			t.Fatal("failed/refused mapped startup naming must leave deviceMapNamingConverged=false")
		}
		if readBootNamingMode() == bootNamingModeMapped {
			t.Fatal("failed/refused mapped startup naming must NOT write mapped boot marker")
		}

		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("subsequent applyConfigLocked failed: %v", err)
		}
		if renameCalls != 0 {
			t.Fatalf("fail-closed gate must suppress live teardown after failed mapped naming; got %d rename(s)", renameCalls)
		}
		if _, err := os.Stat(linkPath); err != nil {
			t.Fatalf("fail-closed gate must preserve .link marker: %v", err)
		}
		if _, err := os.Stat(netPath); err != nil {
			t.Fatalf("fail-closed gate must preserve .network marker: %v", err)
		}
	}

	t.Run("setupInterfaceNaming_refusal", func(t *testing.T) { runCase(t, false) })
	t.Run("bootstrapExit_refusal", func(t *testing.T) { runCase(t, true) })
}

// TestTeardownUnmappedManagedPreservesConfiguredAndClusterInterfaces_19414
// proves that even when live teardown runs (device-map mode), it skips every
// interface configured in cfg or referenced as a cluster control/fabric link
// or fabric parent — including unmapped kernel-named NICs like enp8s0 — while
// still tearing down genuinely removed, unconfigured former mapped NICs.
func TestTeardownUnmappedManagedPreservesConfiguredAndClusterInterfaces_19414(t *testing.T) {
	dir := withTempLinkDir(t)

	for _, name := range []string{
		"fxp0",     // protected management
		"ge-0-0-3", // mapped in dm.Entries
		"ge-0-0-0", // configured data port (unmapped)
		"em0",      // referenced only via chassis cluster control-interface em0.0
		"ge-0-0-2", // referenced only via fab0 LocalFabricMember
		"enp8s0",   // configured unmapped kernel-named NIC (predictable == target)
		"ge-0-0-9", // genuinely removed from BOTH device-map and interfaces
	} {
		seedUnmappedMarkers(t, dir, name)
	}

	savedRestore := teardownRestoreTargetFn
	savedRename := renameInterfaceFn
	savedReload := networkctlReloadFn
	t.Cleanup(func() {
		teardownRestoreTargetFn = savedRestore
		renameInterfaceFn = savedRename
		networkctlReloadFn = savedReload
	})

	teardownRestoreTargetFn = func(target string) (string, bool) {
		if target == "enp8s0" {
			return "enp8s0", true
		}
		return "enp-orig-" + target, true
	}
	var renamed []string
	renameInterfaceFn = func(from, to string) error {
		renamed = append(renamed, from+"->"+to)
		return nil
	}
	reloadCalls := 0
	networkctlReloadFn = func() error {
		reloadCalls++
		return nil
	}

	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				NodeID:           0,
				ControlInterface: "em0.0",
				FabricInterface:  "fab0",
			},
			DeviceMap: &config.DeviceMapConfig{
				Entries:        []config.DeviceMapEntry{{LogicalName: "ge-0/0/3", PCIAddr: "0000:09:00.0"}},
				UnmappedPolicy: config.DeviceMapPolicyLeaveAlone,
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {Name: "ge-0/0/0"},
				"ge-0/0/3": {Name: "ge-0/0/3"},
				"fab0":     {Name: "fab0", LocalFabricMember: "ge-0/0/2"},
				"enp8s0":   {Name: "enp8s0"},
			},
		},
	}

	res, err := teardownUnmappedManaged(cfg, map[string]bool{"fxp0": true}, nil)
	if err != nil {
		t.Fatalf("teardownUnmappedManaged returned unexpected error: %v", err)
	}
	if !res.cycled {
		t.Fatal("expected cycled=true for the genuinely removed ge-0-0-9")
	}
	if !slices.Equal(renamed, []string{"ge-0-0-9->enp-orig-ge-0-0-9"}) {
		t.Fatalf("live renames = %v, want ONLY [ge-0-0-9->enp-orig-ge-0-0-9]", renamed)
	}
	if res.renamed["ge-0-0-9"] != "enp-orig-ge-0-0-9" || len(res.renamed) != 1 {
		t.Fatalf("res.renamed = %v, want only ge-0-0-9", res.renamed)
	}
	if len(res.retained) != 0 {
		t.Fatalf("res.retained = %v, want empty on success", res.retained)
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1", reloadCalls)
	}

	// Only ge-0-0-9 markers should be gone; every configured/cluster/protected/mapped
	// marker must survive intact.
	for _, suffix := range []string{".link", ".network"} {
		if _, err := os.Stat(filepath.Join(dir, linkPrefix+"ge-0-0-9"+suffix)); !os.IsNotExist(err) {
			t.Fatalf("removed ge-0-0-9%s must be reclaimed, stat err=%v", suffix, err)
		}
	}
	for _, keep := range []string{"fxp0", "ge-0-0-3", "ge-0-0-0", "em0", "ge-0-0-2", "enp8s0"} {
		for _, suffix := range []string{".link", ".network"} {
			if _, err := os.Stat(filepath.Join(dir, linkPrefix+keep+suffix)); err != nil {
				t.Fatalf("preserved %s%s was unexpectedly removed: %v", keep, suffix, err)
			}
		}
	}
}

// TestConfiguredNamesForDeviceMapTeardownCoversExtendedRefs_19414 verifies
// Seat 1 finding #3: RG interface monitors, RG IP-monitoring target interfaces,
// security zones, bridge-domain members, routing-instance members, ifCfg.Name,
// declared dotted interfaces (#8994/#9821), and VLAN-ID-mapped logical refs
// are all preserved by configuredNamesForDeviceMapTeardown.
func TestConfiguredNamesForDeviceMapTeardownCoversExtendedRefs_19414(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID: 1,
				NodeID:    0,
				RedundancyGroups: []*config.RedundancyGroup{
					{
						ID: 1,
						InterfaceMonitors: []*config.InterfaceMonitor{
							{Interface: "ge-0/0/10", Weight: 255},
						},
						IPMonitoring: &config.IPMonitoring{
							Targets: []*config.IPMonitorTarget{
								{Address: "192.0.2.1", Interface: "ge-0/0/11.0"},
							},
						},
					},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"alias-key": {Name: "ge-0/0/12"},
				"ge-0/0/5.0": {
					Name: "ge-0/0/5.0",
				},
				"ge-0/0/6": {
					Name: "ge-0/0/6",
					Units: map[int]*config.InterfaceUnit{
						80: {Number: 80, VlanID: 180},
					},
				},
			},
		},
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust": {
					Name:       "trust",
					Interfaces: []string{"ge-0/0/13.0", "ge-0/0/5.0.10", "ge-0/0/6.80"},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{Name: "bd0", Members: []string{"ge-0/0/14.0"}},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "vrf-a", Interfaces: []string{"ge-0/0/15.0"}},
		},
	}

	got := configuredNamesForDeviceMapTeardown(cfg)
	for _, want := range []string{
		"ge-0-0-10",    // RG InterfaceMonitor
		"ge-0-0-11",    // RG IPMonitoring target interface
		"ge-0-0-12",    // ifCfg.Name when map key differs
		"ge-0-0-5.0",   // declared dotted interface (#8994/#9821)
		"ge-0-0-6",     // parent of VLAN-ID-mapped unit
		"ge-0-0-6.180", // VLAN-ID-mapped kernel ref (ResolveKernelIfNameWith)
		"ge-0-0-13",    // security zone interface
		"ge-0-0-14",    // bridge domain member
		"ge-0-0-15",    // routing instance interface
	} {
		if !got[want] {
			t.Errorf("configuredNamesForDeviceMapTeardown missing %q; got=%v", want, got)
		}
	}
}

// TestTeardownUnmappedManagedKernelNamedNICUnconfiguredReclaimsCleanly_19414
// covers the second trigger from #19414: configuring an unmapped kernel-named
// NIC (enp8s0) under device-map leave-alone mode causes networkd.Apply to write
// 10-xpf-enp8s0.link. While configured it must be skipped with zero churn; once
// unconfigured, predictable == target means it ALREADY wears its host-predictable
// name, so teardown reclaims the stale markers cleanly without renaming or
// failing closed. Meanwhile, a truly unresolvable predictable=="" still fails
// closed (#5309).
func TestTeardownUnmappedManagedKernelNamedNICUnconfiguredReclaimsCleanly_19414(t *testing.T) {
	dir := withTempLinkDir(t)
	linkPath, netPath := seedUnmappedMarkers(t, dir, "enp8s0")

	renameCalls, reloadCalls := stubTeardownSeams(t, true, "enp8s0", nil, nil)

	// Step 1: enp8s0 is configured -> skipped (zero churn, zero error).
	configuredCfg := unmappedTeardownConfig()
	configuredCfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"enp8s0": {Name: "enp8s0"},
	}
	if res, err := teardownUnmappedManaged(configuredCfg, nil, nil); err != nil || res.cycled {
		t.Fatalf("configured kernel-named NIC: cycled=%v err=%v, want (false, nil)", res.cycled, err)
	}
	if *renameCalls != 0 || *reloadCalls != 0 {
		t.Fatalf("configured kernel-named NIC caused churn: renames=%d reloads=%d", *renameCalls, *reloadCalls)
	}
	if _, err := os.Stat(linkPath); err != nil {
		t.Fatalf("configured enp8s0 .link was removed: %v", err)
	}

	// Step 2: enp8s0 is unconfigured -> already wears predictable name enp8s0;
	// reclaim stale markers without live rename and without fail-closed error.
	unconfiguredCfg := unmappedTeardownConfig()
	if res, err := teardownUnmappedManaged(unconfiguredCfg, nil, nil); err != nil || res.cycled {
		t.Fatalf("unconfigured kernel-named NIC: cycled=%v err=%v, want (false, nil)", res.cycled, err)
	}
	if *renameCalls != 0 {
		t.Fatalf("already-predictable NIC must not be live-renamed; renames=%d", *renameCalls)
	}
	if *reloadCalls != 1 {
		t.Fatalf("reclaiming stale enp8s0 markers must reload once; reloads=%d", *reloadCalls)
	}
	if _, err := os.Stat(linkPath); !os.IsNotExist(err) {
		t.Fatalf("stale enp8s0 .link must be reclaimed, stat err=%v", err)
	}
	if _, err := os.Stat(netPath); !os.IsNotExist(err) {
		t.Fatalf("stale enp8s0 .network must be reclaimed, stat err=%v", err)
	}

	// Step 3 (#5309 control): predictable=="" on a live xpf-named NIC still
	// fails closed, retains its durable markers, and records ge-0-0-9 in res.retained.
	unkLink, unkNet := seedUnmappedMarkers(t, dir, "ge-0-0-9")
	stubTeardownSeams(t, true, "", nil, nil)
	res, err := teardownUnmappedManaged(unconfiguredCfg, nil, nil)
	if err == nil || res.cycled {
		t.Fatalf("predictable==\"\" must fail closed without cycling: cycled=%v err=%v", res.cycled, err)
	}
	if !res.retained["ge-0-0-9"] {
		t.Fatalf("predictable==\"\" must report ge-0-0-9 in res.retained, got %v", res.retained)
	}
	if _, err := os.Stat(unkLink); err != nil {
		t.Fatalf("predictable==\"\" must retain .link: %v", err)
	}
	if _, err := os.Stat(unkNet); err != nil {
		t.Fatalf("predictable==\"\" must retain .network: %v", err)
	}
}

// TestTeardownUnmappedHookRunsOnTheCallersGoroutine_19414 is the behavioural
// containment proof required by link_cycle_acquisition_site_6871_test.go for
// applyDataplaneAndHACore's beforeTeardownCycle callback: teardownUnmappedManaged
// must invoke beforeCycle synchronously on the caller's goroutine so the
// enclosing defer abandonLinkCycleLease bounds the lease it acquires (#6871/#19414).
func TestTeardownUnmappedHookRunsOnTheCallersGoroutine_19414(t *testing.T) {
	dir := withTempLinkDir(t)
	seedUnmappedMarkers(t, dir, "ge-0-0-9")
	stubTeardownSeams(t, true, "enp99s0", nil, nil)

	caller := goIDFromStack()
	if caller == 0 {
		t.Fatal("fixture: could not read test goroutine id from runtime.Stack")
	}

	ran := false
	var hookGoID uint64
	res, err := teardownUnmappedManaged(leaveAloneMapCfg19414(), nil, func() error {
		ran = true
		hookGoID = goIDFromStack()
		return nil
	})
	if err != nil || !res.cycled || !ran {
		t.Fatalf("teardownUnmappedManaged = (cycled=%v, err=%v), hook ran=%v; want cycled with hook run",
			res.cycled, err, ran)
	}
	if hookGoID != caller {
		t.Fatalf("beforeTeardownCycle ran on goroutine %d, caller %d — must execute synchronously "+
			"so applyDataplaneAndHACore's deferred abandonLinkCycleLease bounds the lease (#6871/#19414)",
			hookGoID, caller)
	}
}

// TestDeviceMapTeardownUsesPrepareAndNotifyLinkCycle_19414 verifies the #5103
// AF_XDP worker-join contract when live teardown DOES rename an unmapped,
// unconfigured former mapped NIC: PrepareLinkCycle runs strictly before
// renameInterfaceFn, NotifyLinkCycle rebinds and releases the lease on success,
// and a PrepareLinkCycle failure skips the rename, retains durable markers,
// unwinds the lease, and fails the commit closed.
func TestDeviceMapTeardownUsesPrepareAndNotifyLinkCycle_19414(t *testing.T) {
	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	t.Run("success_prepares_before_rename_and_notifies_after", func(t *testing.T) {
		dir := withTempLinkDir(t)
		isolateBootNamingAndLifeline19414(t)
		linkPath, netPath := seedUnmappedMarkers(t, dir, "ge-0-0-9")

		lc := &leaseTracingLinkController{}
		d := twoMemberRethDaemon(t, lc)
		d.deviceMapNamingConverged.Store(true)

		savedRestore, savedRename, savedReload := teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn
		t.Cleanup(func() {
			teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn = savedRestore, savedRename, savedReload
		})
		teardownRestoreTargetFn = func(target string) (string, bool) {
			return "enp99s0", target == "ge-0-0-9"
		}
		prepareBeforeRename := false
		renameCalls := 0
		renameInterfaceFn = func(from, to string) error {
			renameCalls++
			prep, _, _, _, _, _ := lc.snapshot()
			prepareBeforeRename = prep == 1
			return nil
		}
		networkctlReloadFn = func() error { return nil }

		if err := d.applyConfigLocked(context.Background(), leaveAloneMapCfg19414()); err != nil {
			t.Fatalf("applyConfigLocked failed: %v", err)
		}
		if renameCalls != 1 {
			t.Fatalf("renameCalls = %d, want 1", renameCalls)
		}
		if !prepareBeforeRename {
			t.Fatal("PrepareLinkCycle must be called BEFORE renameInterfaceFn (#5103)")
		}
		prep, notify, _, _, stillHeld, trace := lc.snapshot()
		if prep != 1 || notify != 1 || stillHeld {
			t.Fatalf("link cycle state = (prepare=%d notify=%d stillHeld=%v trace=%v), want (1, 1, false)",
				prep, notify, stillHeld, trace)
		}
		if _, err := os.Stat(linkPath); !os.IsNotExist(err) {
			t.Fatalf("ge-0-0-9 .link must be removed on success, stat err=%v", err)
		}
		if _, err := os.Stat(netPath); !os.IsNotExist(err) {
			t.Fatalf("ge-0-0-9 .network must be removed on success, stat err=%v", err)
		}
	})

	t.Run("prepare_failure_skips_rename_retains_markers_and_releases_lease", func(t *testing.T) {
		dir := withTempLinkDir(t)
		isolateBootNamingAndLifeline19414(t)
		linkPath, netPath := seedUnmappedMarkers(t, dir, "ge-0-0-9")

		prepErr := errors.New("simulated AF_XDP worker join failure")
		lc := &leaseTracingLinkController{prepareErrSeq: []error{prepErr}}
		d := twoMemberRethDaemon(t, lc)
		d.deviceMapNamingConverged.Store(true)

		savedRestore, savedRename, savedReload := teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn
		t.Cleanup(func() {
			teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn = savedRestore, savedRename, savedReload
		})
		teardownRestoreTargetFn = func(target string) (string, bool) {
			return "enp99s0", target == "ge-0-0-9"
		}
		renameCalls := 0
		renameInterfaceFn = func(from, to string) error {
			renameCalls++
			return nil
		}
		networkctlReloadFn = func() error { return nil }

		err := d.applyConfigLocked(context.Background(), leaveAloneMapCfg19414())
		if err == nil || !errors.Is(err, prepErr) {
			t.Fatalf("applyConfigLocked err = %v, want error wrapping %v", err, prepErr)
		}
		if renameCalls != 0 {
			t.Fatalf("renameInterfaceFn must NOT run when PrepareLinkCycle fails; got %d call(s)", renameCalls)
		}
		if _, statErr := os.Stat(linkPath); statErr != nil {
			t.Fatalf("PrepareLinkCycle failure must retain durable .link: %v", statErr)
		}
		if _, statErr := os.Stat(netPath); statErr != nil {
			t.Fatalf("PrepareLinkCycle failure must retain durable .network: %v", statErr)
		}
		prep, notify, keep, _, stillHeld, trace := lc.snapshot()
		if prep != 1 || notify != 0 || keep != 1 || stillHeld {
			t.Fatalf("failed prepare unwind = (prepare=%d notify=%d keep=%d stillHeld=%v trace=%v), want (1, 0, 1, false)",
				prep, notify, keep, stillHeld, trace)
		}
	})
}

// TestDeviceMapTeardownRetainedMarkersSurviveNetworkdApply_19414 proves Seat 2
// finding #5: when Step 2.45 (teardownUnmappedManaged) fails and retains
// 10-xpf-ge-0-0-9.{link,network} for retry (on PrepareLinkCycle failure OR
// renameInterfaceFn failure), Step 2.5 (a real networkd.Manager running in the
// same directory with empty ManagedInterfaces) MUST NOT sweep those retained
// retry-debt markers. Once the failure clears, the next apply completes the
// rename-back and reclaims both markers cleanly.
func TestDeviceMapTeardownRetainedMarkersSurviveNetworkdApply_19414(t *testing.T) {
	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	type mode struct {
		name      string
		prepErr   error
		renameErr error
	}
	for _, tc := range []mode{
		{name: "prepare_link_cycle_failure", prepErr: errors.New("simulated PrepareLinkCycle failure")},
		{name: "rename_back_failure", renameErr: errors.New("simulated rename-back EBUSY")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := withTempLinkDir(t)
			isolateBootNamingAndLifeline19414(t)
			linkPath, netPath := seedUnmappedMarkers(t, dir, "ge-0-0-9")

			lc := &leaseTracingLinkController{}
			if tc.prepErr != nil {
				lc.prepareErrSeq = []error{tc.prepErr}
			}
			d := twoMemberRethDaemon(t, lc)
			// Wire a REAL networkd.Manager pointing at linkDir so Step 2.5 runs
			// its real stale-file sweep over 10-xpf-*.
			d.networkd = networkd.NewInDir(dir)
			// Return a non-nil ApplyResult (empty ManagedInterfaces) so Step 2.5
			// actually executes ApplyWithPreserved.
			d.setDataplane(&retainedMarkerTestDP19414{
				leaseTracingTestDP: leaseTracingTestDP{link: lc},
			})
			d.deviceMapNamingConverged.Store(true)

			savedRestore, savedRename, savedReload := teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn
			t.Cleanup(func() {
				teardownRestoreTargetFn, renameInterfaceFn, networkctlReloadFn = savedRestore, savedRename, savedReload
			})
			teardownRestoreTargetFn = func(target string) (string, bool) {
				return "enp99s0", target == "ge-0-0-9"
			}
			failRename := tc.renameErr
			renameCalls := 0
			renameInterfaceFn = func(from, to string) error {
				renameCalls++
				if failRename != nil {
					return failRename
				}
				return nil
			}
			networkctlReloadFn = func() error { return nil }

			// Apply 1: fails in Step 2.45; Step 2.5 networkd.ApplyWithPreserved
			// must NOT sweep 10-xpf-ge-0-0-9.{link,network}.
			err := d.applyConfigLocked(context.Background(), leaveAloneMapCfg19414())
			if err == nil {
				t.Fatal("apply 1 must fail closed when teardown fails")
			}
			if _, statErr := os.Stat(linkPath); statErr != nil {
				t.Fatalf("Step 2.5 networkd sweep destroyed retained retry-debt .link: %v", statErr)
			}
			if _, statErr := os.Stat(netPath); statErr != nil {
				t.Fatalf("Step 2.5 networkd sweep destroyed retained retry-debt .network: %v", statErr)
			}

			// Apply 2: injected failure clears -> retry succeeds, renames back,
			// and reclaims both durable markers cleanly.
			failRename = nil
			if err := d.applyConfigLocked(context.Background(), leaveAloneMapCfg19414()); err != nil {
				t.Fatalf("retry apply 2 failed: %v", err)
			}
			if renameCalls == 0 {
				t.Fatal("retry apply 2 must complete the rename-back")
			}
			if _, statErr := os.Stat(linkPath); !os.IsNotExist(statErr) {
				t.Fatalf("retry apply 2 did not reclaim .link, stat err=%v", statErr)
			}
			if _, statErr := os.Stat(netPath); !os.IsNotExist(statErr) {
				t.Fatalf("retry apply 2 did not reclaim .network, stat err=%v", statErr)
			}
		})
	}
}

type retainedMarkerTestDP19414 struct {
	leaseTracingTestDP
}

func (d *retainedMarkerTestDP19414) ApplyConfig(_ context.Context, _ *config.Config) (*dataplane.ApplyResult, error) {
	return &dataplane.ApplyResult{}, nil
}

// TestConfigArrivalMappedNamingSetsConvergedFlag_19414 verifies that a
// config-less HA node which booted positionally keeps deviceMapNamingConverged
// false (and marker "positional") while mapped config-arrival naming fails,
// and flips to converged=true (marker "mapped") once mapped naming succeeds.
func TestConfigArrivalMappedNamingSetsConvergedFlag_19414(t *testing.T) {
	isolateBootNamingAndLifeline19414(t)
	d := newStoreDaemon(t)
	d.emptyHANamingPending.Store(true)
	if err := writeBootNamingMode(bootNamingModePositional); err != nil {
		t.Fatalf("seed positional marker: %v", err)
	}

	savedMapped := enumerateAndRenameMappedFn
	t.Cleanup(func() { enumerateAndRenameMappedFn = savedMapped })

	fail := true
	enumerateAndRenameMappedFn = func(*config.DeviceMapConfig, *config.Config, map[string]bool) error {
		if fail {
			return errors.New("transient mapped naming failure")
		}
		return nil
	}

	cfg := unmappedTeardownConfig()
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/3": {Name: "ge-0/0/3"},
	}

	if ran, err := d.maybeReapplyConfigArrivalNaming(cfg); err != nil || ran {
		t.Fatalf("failed config-arrival naming = (%v, %v), want (false, nil)", ran, err)
	}
	if d.deviceMapNamingConverged.Load() {
		t.Fatal("failed mapped config-arrival naming must NOT set deviceMapNamingConverged")
	}
	if readBootNamingMode() != bootNamingModePositional {
		t.Fatalf("failed config-arrival naming overwrote marker: got %q", readBootNamingMode())
	}

	fail = false
	if ran, err := d.maybeReapplyConfigArrivalNaming(cfg); err != nil || !ran {
		t.Fatalf("succeeded config-arrival naming = (%v, %v), want (true, nil)", ran, err)
	}
	if !d.deviceMapNamingConverged.Load() {
		t.Fatal("succeeded mapped config-arrival naming must set deviceMapNamingConverged=true")
	}
	if readBootNamingMode() != bootNamingModeMapped {
		t.Fatalf("succeeded config-arrival naming marker = %q, want %q", readBootNamingMode(), bootNamingModeMapped)
	}
}

// TestDeviceMapKernelNamedNICApplyDoesNotBrickCommit_19414 drives the real
// applyConfigLocked path for the second #19414 trigger: on a device-map
// leave-alone box, configuring an unmapped kernel-named NIC (enp8s0) leaves
// 10-xpf-enp8s0.link on disk; subsequent applies while configured AND the
// apply that later unconfigures enp8s0 must both succeed without renaming.
func TestDeviceMapKernelNamedNICApplyDoesNotBrickCommit_19414(t *testing.T) {
	dir := withTempLinkDir(t)
	isolateBootNamingAndLifeline19414(t)
	origApply, origDelete := nftApplyPayload, nftDeleteTable
	nftApplyPayload = func(string) ([]byte, error) { return nil, nil }
	nftDeleteTable = func(string, string) ([]byte, error) { return nil, nil }
	t.Cleanup(func() { nftApplyPayload, nftDeleteTable = origApply, origDelete })

	linkPath, netPath := seedUnmappedMarkers(t, dir, "enp8s0")
	renameCalls, reloadCalls := stubTeardownSeams(t, true, "enp8s0", nil, nil)

	lc := &leaseTracingLinkController{}
	d := twoMemberRethDaemon(t, lc)
	d.deviceMapNamingConverged.Store(true)

	configuredCfg := leaveAloneMapCfg19414()
	configuredCfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"enp8s0": {Name: "enp8s0"},
	}
	if err := d.applyConfigLocked(context.Background(), configuredCfg); err != nil {
		t.Fatalf("apply with configured kernel-named enp8s0 failed: %v", err)
	}
	if *renameCalls != 0 || *reloadCalls != 0 {
		t.Fatalf("configured enp8s0 triggered unexpected teardown: renames=%d reloads=%d", *renameCalls, *reloadCalls)
	}
	if _, err := os.Stat(linkPath); err != nil {
		t.Fatalf("configured enp8s0 .link was removed: %v", err)
	}

	if err := d.applyConfigLocked(context.Background(), leaveAloneMapCfg19414()); err != nil {
		t.Fatalf("apply after unconfiguring enp8s0 failed: %v", err)
	}
	if *renameCalls != 0 {
		t.Fatalf("unconfiguring already-predictable enp8s0 must not live-rename: renames=%d", *renameCalls)
	}
	if _, err := os.Stat(linkPath); !os.IsNotExist(err) {
		t.Fatalf("unconfigured enp8s0 .link must be reclaimed, stat err=%v", err)
	}
	if _, err := os.Stat(netPath); !os.IsNotExist(err) {
		t.Fatalf("unconfigured enp8s0 .network must be reclaimed, stat err=%v", err)
	}
}
