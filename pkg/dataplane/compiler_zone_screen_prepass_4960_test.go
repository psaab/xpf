package dataplane

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #17316 (superseding the #4960 / #6894 r5 pre-pass rejection of dangling
// zone->screen references):
//
// Strict commits still reject dangling zone->screen references in pkg/config
// (validateScreenProfileReferencesStrict). On the tolerant/lenient apply path,
// the legacy compiler pre-pass used to reject the whole userspace apply on a
// dangling zone->screen reference, making the userspace snapshot builder's
// #3082/#7168 ScreenMissingProfiles / conservative-default path dead code.
//
// The single-owner design (#17316) makes buildZoneConfig and mapZoneInterface
// infallible for missing screen profiles (resolving them to ScreenProfileID=0
// and screenFlags=0) and drops the "zone screen references" pre-pass row and
// validateZoneScreenReferences sweep. Because zone screen lookup can no longer
// fail mid-loop inside compileZones, #4960's invariant (nothing fallible after
// the first host mutation) is preserved without aborting tolerant applies; the
// userspace snapshot builder (pkg/dataplane/userspace/screens.go) is the sole
// apply-path owner.

// zoneScreenPrePassConfig builds a config with EIGHT valid, interface-carrying
// zones and ONE whose screen-profile reference does not resolve.
func zoneScreenPrePassConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Security.Screen = map[string]*config.ScreenProfile{
		"sp-good-4960": {Name: "sp-good-4960"},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{}
	for i := 0; i < 8; i++ {
		zn := fmt.Sprintf("zone-ok-%d", i)
		ifn := fmt.Sprintf("xpfz4960%c", 'a'+i)
		cfg.Security.Zones[zn] = &config.ZoneConfig{
			Name:          zn,
			ScreenProfile: "sp-good-4960",
			Interfaces:    []string{ifn + ".0"},
		}
		cfg.Interfaces.Interfaces[ifn] = &config.InterfaceConfig{
			Name: ifn,
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{fmt.Sprintf("198.51.100.%d/24", i+1)}},
			},
		}
	}
	// The zone naming a profile the (valid, non-empty) screen set lacks.
	cfg.Security.Zones["zone-bad-screen"] = &config.ZoneConfig{
		Name:          "zone-bad-screen",
		ScreenProfile: "no-such-screen-4960",
	}
	return cfg
}

// TestStaleZoneScreenRefDoesNotAbortCompile_17316 verifies that a dangling
// zone->screen reference no longer aborts the #4960 pre-pass or CompileConfig
// (#17316), and cannot cause a mid-loop abort in programZoneMaps regardless of
// Go map iteration order.
func TestStaleZoneScreenRefDoesNotAbortCompile_17316(t *testing.T) {
	const trials = 24

	for i := 0; i < trials; i++ {
		cfg := zoneScreenPrePassConfig()
		if err := validateBeforeMutate(cfg); err != nil {
			t.Fatalf("trial %d: validateBeforeMutate rejected a dangling zone->screen ref "+
				"(#17316 single-owner path must leave it to the snapshot builder): %v", i, err)
		}

		// CompileConfig must pass the pre-pass and reach compileZones'
		// SetZoneConfig tripwire (never aborting on "no-such-screen-4960").
		dp := &recordingDP{}
		_, err := CompileConfig(dp, cfg, false)
		if err == nil || !strings.Contains(err.Error(), errStopBeforeHostReconcile.Error()) {
			t.Fatalf("trial %d: CompileConfig with a dangling zone->screen ref must reach "+
				"compileZones rather than aborting in pre-pass; want tripwire %q, got: %v",
				i, errStopBeforeHostReconcile, err)
		}
		if dp.zoneConfigCalls != 1 {
			t.Fatalf("trial %d: want 1 SetZoneConfig call at tripwire, got %d", i, dp.zoneConfigCalls)
		}
	}
}

// TestValidZoneScreenRefStillReachesZoneCompile_4960 is the positive control:
// a config whose zones all name a defined profile reaches compileZones cleanly.
func TestValidZoneScreenRefStillReachesZoneCompile_4960(t *testing.T) {
	cfg := zoneScreenPrePassConfig()
	delete(cfg.Security.Zones, "zone-bad-screen")

	dp := &recordingDP{}
	_, err := CompileConfig(dp, cfg, false)

	// recordingDP's tripwire halts the compile at the first SetZoneConfig, so a
	// config that gets that far is one that the pre-pass ACCEPTED.
	if err == nil || !strings.Contains(err.Error(), errStopBeforeHostReconcile.Error()) {
		t.Fatalf("a config whose zones all reference an EXISTING screen profile did "+
			"not reach compileZones — want the SetZoneConfig tripwire, got: %v", err)
	}
	if dp.zoneConfigCalls != 1 {
		t.Errorf("want exactly 1 SetZoneConfig call (the tripwire fires on the first "+
			"zone), got %d", dp.zoneConfigCalls)
	}
}

// TestZoneScreenSweepSkipsEmptyAndNilZones_4960 verifies that both a zone with
// no screen profile and a nil zone slot (reachable on tolerant/HA-peer-sync
// paths) pass validateBeforeMutate and programZoneMaps without error or panic.
func TestZoneScreenSweepSkipsEmptyAndNilZones_4960(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"no-screen": {Name: "no-screen"},
		"nil-slot":  nil,
	}

	if err := validateBeforeMutate(cfg); err != nil {
		t.Fatalf("validateBeforeMutate rejected a zone with no screen-profile and/or a nil zone slot: %v", err)
	}
	result := newValidationResult()
	assignZoneIDs(result, cfg)
	assignScreenIDs(result, cfg)
	dp := &tunnelHostInboundTestDP{}
	if _, err := programZoneMaps(dp, cfg, result); err != nil {
		t.Fatalf("programZoneMaps rejected a zone with no screen-profile and/or a nil zone slot: %v", err)
	}
	noScreenID := result.ZoneIDs["no-screen"]
	zc, ok := dp.zoneCfgs[noScreenID]
	if !ok {
		t.Fatalf("no-screen zone (id %d) was not programmed", noScreenID)
	}
	if zc.ScreenProfileID != 0 {
		t.Fatalf("no-screen zone ScreenProfileID = %d, want 0", zc.ScreenProfileID)
	}
	if _, ok := dp.zoneCfgs[result.ZoneIDs["nil-slot"]]; ok {
		t.Fatalf("nil-slot zone must not be programmed")
	}
}

// TestPrePassReportsTheSamePhaseProductionWould_4960 binds the phase-table
// ORDER behaviourally (#6894 r5 F5, updated for #17316).
//
// With "zone screen references" retired (#17316), a dangling zone->screen
// reference does NOT abort the pre-pass; when a config carries a dangling
// zone->screen reference alongside a broken address-book set AND a bad
// firewall filter protocol, the pre-pass must report "address book" (the first
// failing phase in CompileConfig), not be masked by the dangling screen ref
// and not report the later "firewall filter protocols" row first.
func TestPrePassReportsTheSamePhaseProductionWould_4960(t *testing.T) {
	cfg := zoneScreenPrePassConfig()
	cfg.Security.AddressBook = &config.AddressBook{
		AddressSets: map[string]*config.AddressSet{
			"set-with-missing-member": {
				Name:      "set-with-missing-member",
				Addresses: []string{"no-such-address-4960"},
			},
		},
	}
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"f": {
			Name: "f",
			Terms: []*config.FirewallFilterTerm{
				{Name: "t", Protocols: []string{"bogus-proto-4960"}},
			},
		},
	}

	err := validateBeforeMutate(cfg)
	if err == nil {
		t.Fatal("a config with a broken address-book set and a bad filter protocol passed the pre-pass")
	}

	// PRODUCTION's order: compileAddressBook runs ahead of compileFirewallFilters,
	// and dangling zone->screen references do not fail compileZones (#17316).
	if !strings.Contains(err.Error(), "validate address book:") {
		t.Errorf("the pre-pass reported %q, want \"validate address book:\" (the first failing phase in CompileConfig)", err.Error())
	}
}

// TestScreenIDsKeySetMirrorsConfig_4960 pins the construction invariant that
// assignScreenIDs populates ScreenIDs by ranging cfg.Security.Screen, so the
// two zone->screen lookup sites (buildZoneConfig against result.ScreenIDs and
// mapZoneInterface against cfg.Security.Screen) always agree on which profiles
// are defined vs missing (resolving missing profiles to 0, #17316).
func TestScreenIDsKeySetMirrorsConfig_4960(t *testing.T) {
	for _, tc := range []struct {
		name    string
		screens map[string]*config.ScreenProfile
	}{
		{"empty", map[string]*config.ScreenProfile{}},
		{"one", map[string]*config.ScreenProfile{"a": {Name: "a"}}},
		{"several", map[string]*config.ScreenProfile{
			"zeta": {Name: "zeta"}, "alpha": {Name: "alpha"}, "mid": {Name: "mid"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Security.Screen = tc.screens
			result := newValidationResult()
			assignScreenIDs(result, cfg)

			if len(result.ScreenIDs) != len(cfg.Security.Screen) {
				t.Fatalf("ScreenIDs has %d entries, cfg.Security.Screen has %d — the "+
					"two key sets have diverged (#6894 r5 F2)",
					len(result.ScreenIDs), len(cfg.Security.Screen))
			}
			for name := range cfg.Security.Screen {
				if _, ok := result.ScreenIDs[name]; !ok {
					t.Errorf("profile %q is in cfg.Security.Screen but not ScreenIDs (#6894 r5 F2)", name)
				}
			}
			for name := range result.ScreenIDs {
				if _, ok := cfg.Security.Screen[name]; !ok {
					t.Errorf("ScreenIDs carries %q, which cfg.Security.Screen does not (#6894 r5 F2)", name)
				}
			}
		})
	}
}

// TestCompileZonesToleratesStaleScreenRefWithZeroID_17316 verifies that
// programZoneMaps / buildZoneConfig never abort mid-loop on a dangling
// zone->screen reference (#17316): valid zones receive their assigned non-zero
// ScreenProfileID while a zone referencing a missing profile receives
// ScreenProfileID == 0 (leaving enforcement of the #7168 conservative default
// to the userspace snapshot builder).
func TestCompileZonesToleratesStaleScreenRefWithZeroID_17316(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Screen = map[string]*config.ScreenProfile{
		"sp-good-4960": {Name: "sp-good-4960"},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"zone-ok-0":       {Name: "zone-ok-0", ScreenProfile: "sp-good-4960"},
		"zone-ok-1":       {Name: "zone-ok-1", ScreenProfile: "sp-good-4960"},
		"zone-bad-screen": {Name: "zone-bad-screen", ScreenProfile: "no-such-screen-4960"},
	}
	result := newValidationResult()
	assignZoneIDs(result, cfg)
	assignScreenIDs(result, cfg)

	dp := &tunnelHostInboundTestDP{}
	if _, err := programZoneMaps(dp, cfg, result); err != nil {
		t.Fatalf("programZoneMaps aborted on a dangling zone->screen reference (#17316): %v", err)
	}
	goodID := result.ScreenIDs["sp-good-4960"]
	if goodID == 0 {
		t.Fatal("premise: assignScreenIDs assigned 0 to sp-good-4960")
	}
	for _, name := range []string{"zone-ok-0", "zone-ok-1"} {
		zc, ok := dp.zoneCfgs[result.ZoneIDs[name]]
		if !ok {
			t.Fatalf("valid zone %q was not programmed", name)
		}
		if zc.ScreenProfileID != goodID {
			t.Errorf("zone %q ScreenProfileID = %d, want %d", name, zc.ScreenProfileID, goodID)
		}
	}
	badZC, ok := dp.zoneCfgs[result.ZoneIDs["zone-bad-screen"]]
	if !ok {
		t.Fatal("dangling-screen zone was not programmed")
	}
	if badZC.ScreenProfileID != 0 {
		t.Errorf("dangling-screen zone ScreenProfileID = %d, want 0", badZC.ScreenProfileID)
	}
}

type mapZoneScreenTestDP17316 struct {
	DataPlane
	setZoneCalls []struct {
		ifindex     int
		vlanID      uint16
		zoneID      uint32
		screenFlags uint32
	}
}

func (d *mapZoneScreenTestDP17316) SetZoneConfig(uint32, ZoneConfig) error { return nil }
func (d *mapZoneScreenTestDP17316) AddTxPort(int) error                    { return nil }
func (d *mapZoneScreenTestDP17316) SetZone(ifindex int, vlanID uint16, zoneID uint32, _ uint32, _ uint8, _ uint8, screenFlags uint32) error {
	d.setZoneCalls = append(d.setZoneCalls, struct {
		ifindex     int
		vlanID      uint16
		zoneID      uint32
		screenFlags uint32
	}{ifindex: ifindex, vlanID: vlanID, zoneID: zoneID, screenFlags: screenFlags})
	return nil
}

// TestMapZoneInterfaceToleratesDanglingScreenProfile_17316 is the direct
// fail-on-revert regression test for mapZoneInterface's screen-profile lookup
// (compiler_iface.go): attaching a resolvable interface to a zone whose screen
// profile is missing must succeed with screenFlags == 0 (never aborting with
// "screen profile ... not found"), while a defined screen profile still
// populates its compiled screenFlags bitmask.
func TestMapZoneInterfaceToleratesDanglingScreenProfile_17316(t *testing.T) {
	const phys = "ge-0-0-17"
	const idx = 17316

	for _, tc := range []struct {
		name      string
		profile   string
		screens   map[string]*config.ScreenProfile
		wantFlags uint32
	}{
		{
			name:      "dangling_screen_resolves_to_zero_flags",
			profile:   "no-such-screen-17316",
			screens:   map[string]*config.ScreenProfile{},
			wantFlags: 0,
		},
		{
			name:    "defined_screen_control_sets_flags",
			profile: "land-screen-17316",
			screens: map[string]*config.ScreenProfile{
				"land-screen-17316": {
					Name: "land-screen-17316",
					TCP:  config.TCPScreen{Land: true},
				},
			},
			wantFlags: ScreenLandAttack,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Security.Screen = tc.screens
			cfg.Security.Zones = map[string]*config.ZoneConfig{
				"trust": {
					Name:          "trust",
					ScreenProfile: tc.profile,
					Interfaces:    []string{phys + ".0"},
				},
			}
			cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
				phys: {
					Name: phys,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
			}
			result := newValidationResult()
			assignZoneIDs(result, cfg)
			assignScreenIDs(result, cfg)
			result.rxTagStripOffCache[phys] = true
			link := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
				Name: phys, Index: idx, EncapType: "ether",
			}}
			result.ifCache[phys] = &net.Interface{Index: idx, Name: phys}
			result.linkCache[phys] = link
			result.linkIdxMap[idx] = link

			dp := &mapZoneScreenTestDP17316{}
			st := newZoneMapState()
			st.physDesired = planPhysDesired(cfg)
			if err := st.mapZoneInterface(dp, cfg, result, "trust", cfg.Security.Zones["trust"], result.ZoneIDs["trust"], phys+".0", map[string]uint32{}); err != nil {
				t.Fatalf("mapZoneInterface(%q): %v", tc.profile, err)
			}
			if len(dp.setZoneCalls) != 1 {
				t.Fatalf("SetZone calls = %d, want 1", len(dp.setZoneCalls))
			}
			got := dp.setZoneCalls[0]
			if got.ifindex != idx || got.zoneID != result.ZoneIDs["trust"] || got.screenFlags != tc.wantFlags {
				t.Fatalf("SetZone = %+v, want {ifindex:%d vlanID:0 zoneID:%d screenFlags:%#x}",
					got, idx, result.ZoneIDs["trust"], tc.wantFlags)
			}
		})
	}
}
