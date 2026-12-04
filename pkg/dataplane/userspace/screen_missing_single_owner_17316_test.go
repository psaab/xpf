package userspace

import (
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func markShimLoaded17316(t *testing.T, bpfShim *dataplane.Manager) {
	t.Helper()
	if bpfShim == nil {
		t.Fatal("markShimLoaded17316: bpfShim is nil")
	}
	rv := reflect.ValueOf(bpfShim).Elem().FieldByName("loaded")
	if !rv.IsValid() || !rv.CanAddr() {
		t.Fatal("markShimLoaded17316: dataplane.Manager.loaded field unavailable")
	}
	if rv.Type() != reflect.TypeOf(atomic.Bool{}) {
		t.Fatalf("markShimLoaded17316: dataplane.Manager.loaded has type %s, want atomic.Bool", rv.Type())
	}
	(*atomic.Bool)(unsafe.Pointer(rv.UnsafeAddr())).Store(true)
}

func parseSetTree17316(t *testing.T, lines []string) *config.ConfigTree {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range lines {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	return tree
}

// newRealShimCompileManager17316 constructs a Manager whose Compile path runs
// the real m.bpfShim.CompileUserspaceShim (with the real #4960 discarding
// pre-pass — compileUserspaceShimHook is intentionally nil) and captures the
// published ConfigSnapshot sent over apply_snapshot.
func newRealShimCompileManager17316(t *testing.T, cfg *config.Config) (*Manager, *[]*ConfigSnapshot) {
	t.Helper()
	t.Cleanup(dataplane.SetLinkPinPathForTest(t.TempDir()))
	t.Cleanup(dataplane.SetLegacyMapPinPathForTest(t.TempDir()))
	ucfg := deriveUserspaceConfig(cfg)
	seed, err := buildSnapshot(&config.Config{}, ucfg, 1, 0)
	if err != nil {
		t.Fatalf("build seed snapshot: %v", err)
	}

	m := New()
	markShimLoaded17316(t, m.bpfShim)
	// Never bypass CompileUserspaceShim: this probe exists specifically to
	// drive the real dataplane compiler pre-pass + compileZones + snapshot
	// builder end to end.
	if m.compileUserspaceShimHook != nil {
		t.Fatal("premise: compileUserspaceShimHook must be nil")
	}
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.cfg = ucfg
	m.syncCancel = func() {}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	m.xskLivenessProven = true
	m.neighborsPrewarmed = true
	m.lastSnapshot = seed
	m.generation = seed.Generation
	m.publishedSnapshot = seed.Generation
	m.publishedPlanKey = snapshotBindingPlanKey(seed)
	t.Cleanup(func() {
		m.mu.Lock()
		cancel, done := m.syncCancel, m.syncDone
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	})

	var published []*ConfigSnapshot
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type == "apply_snapshot" && req.Snapshot != nil {
			cp := *req.Snapshot
			published = append(published, &cp)
			if status != nil {
				*status = ProcessStatus{
					ConfigSnapshotProtocolVersion: ProtocolVersion,
					LastSnapshotGeneration:        req.Snapshot.Generation,
					LastFIBGeneration:             req.Snapshot.FIBGeneration,
					Enabled:                       true,
					Workers:                       1,
					Capabilities:                  UserspaceCapabilities{ForwardingSupported: true},
				}
			}
			return nil
		}
		if status != nil {
			*status = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
		}
		return nil
	}
	return m, &published
}

// TestManagerCompileSingleOwnerDanglingZoneScreen_17316 is the #17316
// (R4-Q29-05) end-to-end regression test:
//
//  1. Strict commit (config.CompileConfig) STILL rejects a dangling zone->screen
//     reference ("trust" -> "gone").
//  2. Tolerant load (config.CompileConfigLenient) succeeds with the documented
//     #7168 substituted conservative-default warning, AND Manager.Compile —
//     driving the real CompileUserspaceShim + #4960 discarding pre-pass —
//     succeeds instead of refusing the whole apply, publishing a snapshot with
//     ScreenMissingProfiles == [{Zone: "trust", Profile: "gone"}] and the
//     #7168/#15789 conservative-default posture.
//  3. Controls: a defined screen profile publishes ScreenMissingProfiles empty
//     and Screens populated; a quarantined collision-loser zone (#14338) does
//     not leak into ScreenMissingProfiles or Screens.
func TestManagerCompileSingleOwnerDanglingZoneScreen_17316(t *testing.T) {
	t.Run("dangling_profile_publishes_missing_ref_via_real_shim", func(t *testing.T) {
		tree := parseSetTree17316(t, []string{
			"set security zones security-zone trust screen gone",
		})

		// Strict commit MUST still reject dangling zone->screen references.
		if _, err := config.CompileConfig(tree); err == nil {
			t.Fatal("strict CompileConfig accepted dangling zone->screen reference trust->gone")
		} else if !strings.Contains(err.Error(), `undefined screen profile "gone"`) {
			t.Fatalf("strict CompileConfig error = %q, want mention of undefined screen profile \"gone\"", err)
		}

		// Lenient compile MUST succeed with the expected warning describing
		// the #7168 conservative default.
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v", err)
		}
		joinedWarnings := strings.Join(cfg.Warnings, "\n")
		if !strings.Contains(joinedWarnings, `undefined screen profile "gone"`) ||
			!strings.Contains(joinedWarnings, "conservative default") {
			t.Fatalf("lenient warnings missing expected dangling-screen/#7168 notice:\n%s", joinedWarnings)
		}

		// End-to-end Manager.Compile through the REAL CompileUserspaceShim
		// must succeed and publish ScreenMissingProfiles == [{trust gone}].
		m, published := newRealShimCompileManager17316(t, cfg)
		if _, err := m.Compile(cfg); err != nil {
			t.Fatalf("Manager.Compile refused lenient config with dangling zone->screen ref (#17316): %v", err)
		}
		if len(*published) != 1 {
			t.Fatalf("published snapshots = %d, want 1", len(*published))
		}
		snap := (*published)[0]
		if len(snap.ScreenMissingProfiles) != 1 ||
			snap.ScreenMissingProfiles[0].Zone != "trust" ||
			snap.ScreenMissingProfiles[0].Profile != "gone" {
			t.Fatalf("snap.ScreenMissingProfiles = %+v, want [{Zone:trust Profile:gone}]", snap.ScreenMissingProfiles)
		}
		if len(snap.Screens) != 0 {
			t.Fatalf("dangling screen profile must not fabricate a snap.Screens row, got %+v", snap.Screens)
		}
		if len(snap.ScreenInertProfiles) != 0 {
			t.Fatalf("dangling screen profile must not appear in ScreenInertProfiles, got %+v", snap.ScreenInertProfiles)
		}
		// Conservative-default semantics (#7168 / #15789): missing-profile zone
		// gets fail-closed LAND DROP in the XDP shim map and carries the
		// conservative-default warning surface.
		landEntries := buildUserspaceLandScreenEntries(snap)
		if got := landEntries[config.StableZoneID("trust")]; got != landScreenDrop {
			t.Fatalf("land_screen entry for missing-profile zone trust = %d, want landScreenDrop (%d)", got, landScreenDrop)
		}
		warnLines := strings.Join(ScreenUnresolvedProfileLines(cfg), "\n")
		if !strings.Contains(warnLines, "Zone trust references undefined screen profile 'gone'") ||
			!strings.Contains(warnLines, "conservative default") {
			t.Fatalf("ScreenUnresolvedProfileLines = %q, want trust/'gone' conservative-default notice", warnLines)
		}
	})

	t.Run("defined_profile_control", func(t *testing.T) {
		tree := parseSetTree17316(t, []string{
			"set security screen ids-option gone tcp land",
			"set security zones security-zone trust screen gone",
		})
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("strict CompileConfig rejected defined screen profile: %v", err)
		}

		m, published := newRealShimCompileManager17316(t, cfg)
		if _, err := m.Compile(cfg); err != nil {
			t.Fatalf("Manager.Compile failed for defined screen profile: %v", err)
		}
		if len(*published) != 1 {
			t.Fatalf("published snapshots = %d, want 1", len(*published))
		}
		snap := (*published)[0]
		if len(snap.ScreenMissingProfiles) != 0 {
			t.Fatalf("defined profile produced ScreenMissingProfiles = %+v, want empty", snap.ScreenMissingProfiles)
		}
		if len(snap.Screens) != 1 || snap.Screens[0].Zone != "trust" || !snap.Screens[0].Land {
			t.Fatalf("snap.Screens = %+v, want [{Zone:trust Land:true}]", snap.Screens)
		}
	})

	t.Run("quarantined_zone_control_14338", func(t *testing.T) {
		if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
			t.Fatal("premise broken: zzq17760 and zzq8100 no longer collide")
		}

		// Quarantined collision loser (zzq8100) has dangling screen "gone";
		// survivor (zzq17760) has defined screen "good".
		treeLoserMissing := parseSetTree17316(t, []string{
			"set security screen ids-option good tcp land",
			"set security zones security-zone zzq17760 screen good",
			"set security zones security-zone zzq8100 screen gone",
		})
		cfgLoser, err := config.CompileConfigLenient(treeLoserMissing)
		if err != nil {
			t.Fatalf("CompileConfigLenient (loser missing): %v", err)
		}
		if _, excluded := config.ZoneQuarantineExclusionsForConfig(cfgLoser)["zzq8100"]; !excluded {
			t.Fatalf("premise broken: zzq8100 not quarantined")
		}
		m1, pub1 := newRealShimCompileManager17316(t, cfgLoser)
		if _, err := m1.Compile(cfgLoser); err != nil {
			t.Fatalf("Manager.Compile (quarantined loser missing screen): %v", err)
		}
		if len(*pub1) != 1 {
			t.Fatalf("published snapshots = %d, want 1", len(*pub1))
		}
		snap1 := (*pub1)[0]
		if len(snap1.ScreenMissingProfiles) != 0 {
			t.Fatalf("quarantined loser leaked into ScreenMissingProfiles: %+v", snap1.ScreenMissingProfiles)
		}
		if len(snap1.Screens) != 1 || snap1.Screens[0].Zone != "zzq17760" {
			t.Fatalf("snap1.Screens = %+v, want only survivor zzq17760", snap1.Screens)
		}

		// Survivor (zzq17760) has dangling screen "gone"; quarantined loser
		// (zzq8100) has defined screen "good". Survivor must appear in
		// ScreenMissingProfiles and loser must stay excluded from Screens.
		treeSurvivorMissing := parseSetTree17316(t, []string{
			"set security screen ids-option good tcp land",
			"set security zones security-zone zzq17760 screen gone",
			"set security zones security-zone zzq8100 screen good",
		})
		cfgSurvivor, err := config.CompileConfigLenient(treeSurvivorMissing)
		if err != nil {
			t.Fatalf("CompileConfigLenient (survivor missing): %v", err)
		}
		m2, pub2 := newRealShimCompileManager17316(t, cfgSurvivor)
		if _, err := m2.Compile(cfgSurvivor); err != nil {
			t.Fatalf("Manager.Compile (survivor missing screen): %v", err)
		}
		if len(*pub2) != 1 {
			t.Fatalf("published snapshots = %d, want 1", len(*pub2))
		}
		snap2 := (*pub2)[0]
		if len(snap2.ScreenMissingProfiles) != 1 ||
			snap2.ScreenMissingProfiles[0].Zone != "zzq17760" ||
			snap2.ScreenMissingProfiles[0].Profile != "gone" {
			t.Fatalf("snap2.ScreenMissingProfiles = %+v, want [{Zone:zzq17760 Profile:gone}]", snap2.ScreenMissingProfiles)
		}
		if len(snap2.Screens) != 0 {
			t.Fatalf("quarantined loser leaked into snap2.Screens: %+v", snap2.Screens)
		}
	})
}
