package userspace

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/psaab/xpf/pkg/config"
)

func TestBuildUserspaceHostScreenEntries16009(t *testing.T) {
	snap := &ConfigSnapshot{
		Screens: []ScreenProfileSnapshot{
			{
				Zone:         "full",
				PingDeath:    true,
				Teardrop:     true,
				ICMPFragment: true,
				SynFrag:      true,
				SourceRoute:  true,
				SynFin:       true,
				NoFlag:       true,
				FinNoAck:     true,
				WinNuke:      true,
			},
			{
				Zone:             "audit",
				SynFin:           true,
				Teardrop:         true,
				AlarmWithoutDrop: true,
			},
			{
				Zone:              "floodonly",
				SYNFloodThreshold: 1000,
			},
			{
				Zone:              "floodaudit",
				UDPFloodThreshold: 500,
				AlarmWithoutDrop:  true,
			},
		},
		ScreenMissingProfiles: []ScreenMissingProfileRef{
			{Zone: "undef", Profile: "gone"},
			{Zone: "badnumdrop", Profile: "bad1", AlarmWithoutDrop: false},
			{Zone: "badnumaudit", Profile: "bad2", AlarmWithoutDrop: true},
		},
		ScreenInertProfiles: []ScreenMissingProfileRef{
			{Zone: "inertdrop", Profile: "empty", AlarmWithoutDrop: false},
			{Zone: "inertaudit", Profile: "auditonly", AlarmWithoutDrop: true},
		},
	}

	got := buildUserspaceHostScreenEntries(snap)
	want := map[string]uint16{
		"full":        hostScreenAllChecks,
		"audit":       hostScreenSynFin | hostScreenTeardrop | hostScreenAlarmOnly,
		"floodonly":   0,
		"floodaudit":  hostScreenAlarmOnly,
		"undef":       hostScreenConservativeDefault,
		"badnumdrop":  hostScreenConservativeDefault,
		"badnumaudit": hostScreenConservativeDefault | hostScreenAlarmOnly,
		"inertdrop":   hostScreenConservativeDefault,
		"inertaudit":  hostScreenConservativeDefault | hostScreenAlarmOnly,
	}
	if len(got) != len(want) {
		t.Fatalf("len(entries) = %d, want %d (%v)", len(got), len(want), got)
	}
	for zone, wantMask := range want {
		id := config.StableZoneID(zone)
		mask, ok := got[id]
		if !ok || mask != wantMask {
			t.Errorf("zone %q (id=%d) = (%#04x, %v), want (%#04x, true)", zone, id, mask, ok, wantMask)
		}
	}

	if gotNil := buildUserspaceHostScreenEntries(nil); len(gotNil) != 0 {
		t.Fatalf("nil snapshot produced %v, want empty", gotNil)
	}

	// Unscreened zone gets no row.
	unscreened := &ConfigSnapshot{
		Zones: []ZoneSnapshot{{Name: "plain", ID: 1}},
	}
	if gotPlain := buildUserspaceHostScreenEntries(unscreened); len(gotPlain) != 0 {
		t.Fatalf("unscreened zone produced %v, want empty", gotPlain)
	}
}

func TestBuildUserspaceHostScreenIndependentQ1Bits16009(t *testing.T) {
	for combo := uint16(0); combo < 16; combo++ {
		snap := ScreenProfileSnapshot{
			Zone:     "q1",
			SynFin:   (combo & 1) != 0,
			NoFlag:   (combo & 2) != 0,
			FinNoAck: (combo & 4) != 0,
			WinNuke:  (combo & 8) != 0,
		}
		var want uint16
		if snap.SynFin {
			want |= hostScreenSynFin
		}
		if snap.NoFlag {
			want |= hostScreenNoFlag
		}
		if snap.FinNoAck {
			want |= hostScreenFinNoAck
		}
		if snap.WinNuke {
			want |= hostScreenWinNuke
		}
		if got := hostScreenMaskFor(snap); got != want {
			t.Fatalf("combo %d: mask = %#04x, want %#04x", combo, got, want)
		}
	}
}

func TestBuildUserspaceHostScreenCollisionPoisonsFailClosed16009(t *testing.T) {
	// Same zone appearing with differing masks (or StableZoneID collision)
	// poisons fail-closed to hostScreenAllChecks (drop, no alarm).
	snap := &ConfigSnapshot{
		Screens: []ScreenProfileSnapshot{
			{Zone: "collide", SynFin: true, AlarmWithoutDrop: true},
			{Zone: "collide", Teardrop: true, AlarmWithoutDrop: true},
		},
	}
	got := buildUserspaceHostScreenEntries(snap)
	id := config.StableZoneID("collide")
	if mask, ok := got[id]; !ok || mask != hostScreenAllChecks {
		t.Fatalf("collision mask = (%#04x, %v), want hostScreenAllChecks (%#04x, true) with alarm cleared",
			mask, ok, hostScreenAllChecks)
	}
}

func TestCheckHostScreenCapacity16009(t *testing.T) {
	if err := checkHostScreenCapacity(userspaceHostScreenMaxZoneEntries); err != nil {
		t.Fatalf("at max zone capacity (%d) returned error: %v", userspaceHostScreenMaxZoneEntries, err)
	}
	err := checkHostScreenCapacity(userspaceHostScreenMaxZoneEntries + 1)
	if err == nil {
		t.Fatalf("over max zone capacity (%d) returned nil, want error", userspaceHostScreenMaxZoneEntries+1)
	}
	if !isHostScreenCapacityError(err) {
		t.Fatalf("isHostScreenCapacityError(%v) = false, want true", err)
	}
}

func TestHostScreenConstantsMatchRustShim16009(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "userspace-xdp", "src", "host_screen.rs"))
	if err != nil {
		t.Fatalf("read host_screen.rs: %v", err)
	}
	src := string(raw)
	re := regexp.MustCompile(`(?m)^pub const (HOST_SCREEN_[A-Z0-9_]+): u16 = 1 << (\d+);`)
	rustBits := map[string]uint16{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		shift, err := strconv.Atoi(m[2])
		if err != nil {
			t.Fatalf("parse shift %q: %v", m[2], err)
		}
		rustBits[m[1]] = 1 << uint(shift)
	}
	want := map[string]uint16{
		"HOST_SCREEN_PING_DEATH":   hostScreenPingDeath,
		"HOST_SCREEN_TEARDROP":     hostScreenTeardrop,
		"HOST_SCREEN_ICMP_FRAG":    hostScreenICMPFrag,
		"HOST_SCREEN_SYN_FRAG":     hostScreenSynFrag,
		"HOST_SCREEN_SOURCE_ROUTE": hostScreenSourceRoute,
		"HOST_SCREEN_SYN_FIN":      hostScreenSynFin,
		"HOST_SCREEN_NO_FLAG":      hostScreenNoFlag,
		"HOST_SCREEN_FIN_NO_ACK":   hostScreenFinNoAck,
		"HOST_SCREEN_WINNUKE":      hostScreenWinNuke,
		"HOST_SCREEN_ALARM_ONLY":   hostScreenAlarmOnly,
	}
	if len(rustBits) != len(want) {
		t.Fatalf("parsed %d Rust HOST_SCREEN_* bit constants, want %d (%v)", len(rustBits), len(want), rustBits)
	}
	for name, goVal := range want {
		rustVal, ok := rustBits[name]
		if !ok || rustVal != goVal {
			t.Errorf("%s: Rust=%#04x (ok=%v), Go=%#04x", name, rustVal, ok, goVal)
		}
	}
	if !regexp.MustCompile(`(?m)^pub const HOST_SCREEN_POPULATED_SENTINEL_KEY: u32 = 0;`).MatchString(src) {
		t.Errorf("Rust HOST_SCREEN_POPULATED_SENTINEL_KEY drifted from Go hostScreenPopulatedSentinelKey=%d", hostScreenPopulatedSentinelKey)
	}
	if !regexp.MustCompile(`(?m)^pub const HOST_SCREEN_POPULATED_SENTINEL_VAL: u16 = 1;`).MatchString(src) {
		t.Errorf("Rust HOST_SCREEN_POPULATED_SENTINEL_VAL drifted from Go hostScreenPopulatedSentinelVal=%d", hostScreenPopulatedSentinelVal)
	}
}

func newHostScreenMap16009(t *testing.T, maxEntries uint32) *ebpf.Map {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("RemoveMemlock: %v", err)
	}
	hostMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    4,
		ValueSize:  2,
		MaxEntries: maxEntries,
	})
	if err != nil {
		skipIfBPFMapUnavailable(t, "new userspace_host_screen map", err)
	}
	t.Cleanup(func() { hostMap.Close() })
	return hostMap
}

func TestSyncUserspaceHostScreenMapReconcilesAndReapsStale16009(t *testing.T) {
	m := New()
	hostMap := newHostScreenMap16009(t, 64)

	// Seed a stale row from a prior daemon/config.
	staleID := uint32(99999)
	if err := hostMap.Update(staleID, uint16(hostScreenAllChecks), ebpf.UpdateAny); err != nil {
		t.Fatalf("seed stale row: %v", err)
	}

	desired := map[uint32]uint16{
		config.StableZoneID("trust"): hostScreenSynFin | hostScreenTeardrop,
		config.StableZoneID("flood"): 0,
	}
	if err := m.syncUserspaceHostScreenMapLocked(hostMap, desired); err != nil {
		t.Fatalf("syncUserspaceHostScreenMapLocked: %v", err)
	}

	// Stale row must be reaped.
	var gotVal uint16
	if err := hostMap.Lookup(staleID, &gotVal); err == nil {
		t.Fatalf("stale row %d still present with value %#04x", staleID, gotVal)
	}
	// Populated sentinel key 0 -> 1 must be present.
	if err := hostMap.Lookup(hostScreenPopulatedSentinelKey, &gotVal); err != nil || gotVal != hostScreenPopulatedSentinelVal {
		t.Fatalf("populated sentinel = (%#04x, %v), want (%#04x, nil)", gotVal, err, hostScreenPopulatedSentinelVal)
	}
	for k, wantVal := range desired {
		if err := hostMap.Lookup(k, &gotVal); err != nil || gotVal != wantVal {
			t.Fatalf("zone %d = (%#04x, %v), want (%#04x, nil)", k, gotVal, err, wantVal)
		}
	}
	// Idempotent second sync.
	if err := m.syncUserspaceHostScreenMapLocked(hostMap, desired); err != nil {
		t.Fatalf("second syncUserspaceHostScreenMapLocked: %v", err)
	}
	// Empty desired set (all zones unscreened) still keeps sentinel key 0 -> 1
	// and reaps every zone row.
	if err := m.syncUserspaceHostScreenMapLocked(hostMap, map[uint32]uint16{}); err != nil {
		t.Fatalf("empty-desired syncUserspaceHostScreenMapLocked: %v", err)
	}
	if err := hostMap.Lookup(hostScreenPopulatedSentinelKey, &gotVal); err != nil || gotVal != hostScreenPopulatedSentinelVal {
		t.Fatalf("sentinel after empty sync = (%#04x, %v), want (%#04x, nil)", gotVal, err, hostScreenPopulatedSentinelVal)
	}
	for k := range desired {
		if err := hostMap.Lookup(k, &gotVal); err == nil {
			t.Fatalf("zone %d survived empty sync with val=%#04x", k, gotVal)
		}
	}
}

// #16689 / #16009: small-capacity prune-first proof. A 3-entry map holding
// {0:1, trust, untrust} is full. Reconciling to {trust, dmz} has union size 4 > 3,
// so stale zone rows MUST be pruned before inserting replacements, while
// never deleting sentinel key 0.
func TestSyncUserspaceHostScreenMapDeletesStaleBeforeAddingReplacement16009(t *testing.T) {
	m := New()
	hostMap := newHostScreenMap16009(t, 3)

	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	dmzID := config.StableZoneID("dmz")

	for k, v := range map[uint32]uint16{
		hostScreenPopulatedSentinelKey: hostScreenPopulatedSentinelVal,
		trustID:                        hostScreenSynFin,
		untrustID:                      hostScreenTeardrop,
	} {
		if err := hostMap.Update(k, v, ebpf.UpdateAny); err != nil {
			t.Fatalf("seed key=%d: %v", k, err)
		}
	}

	desired := map[uint32]uint16{
		trustID: hostScreenSynFin,
		dmzID:   hostScreenPingDeath,
	}
	if err := m.syncUserspaceHostScreenMapLocked(hostMap, desired); err != nil {
		t.Fatalf("syncUserspaceHostScreenMapLocked on full map failed: %v (stale zone rows must be pruned first, #16689)", err)
	}
	var gotVal uint16
	if err := hostMap.Lookup(untrustID, &gotVal); err == nil {
		t.Fatalf("stale untrust row %d survived prune-first sync", untrustID)
	}
	if err := hostMap.Lookup(hostScreenPopulatedSentinelKey, &gotVal); err != nil || gotVal != hostScreenPopulatedSentinelVal {
		t.Fatalf("sentinel = (%#04x, %v), want (%#04x, nil)", gotVal, err, hostScreenPopulatedSentinelVal)
	}
	if err := hostMap.Lookup(dmzID, &gotVal); err != nil || gotVal != hostScreenPingDeath {
		t.Fatalf("dmz = (%#04x, %v), want (%#04x, nil)", gotVal, err, hostScreenPingDeath)
	}
}

// #16009: pre-mutation capacity preflight in syncUserspaceClassifierMapsLocked
// rejects an over-capacity host-screen set BEFORE mutating any map, and
// syncUserspaceClassifierMapsFailClosedLocked exempts that refusal so
// userspace_ctrl stays enabled on the previous plan.
func TestSyncUserspaceClassifierMapsFailClosedExemptsHostScreenCapacity16009(t *testing.T) {
	m := New()
	ctrl := &fakeCtrlMap{stored: userspaceCtrlValue{Enabled: 1}, haveStored: true}
	m.failClosedCtrlMapHook = ctrl

	screens := make([]ScreenProfileSnapshot, userspaceHostScreenMaxZoneEntries+1)
	for i := range screens {
		screens[i] = ScreenProfileSnapshot{
			Zone:   "z" + strconv.Itoa(i),
			SynFin: true,
		}
	}
	err := m.syncUserspaceClassifierMapsFailClosedLocked(&ConfigSnapshot{Screens: screens})
	if err == nil || !isHostScreenCapacityError(err) {
		t.Fatalf("err = %v, want host screen capacity error", err)
	}
	if ctrl.updates != 0 {
		t.Fatalf("userspace_ctrl was updated %d time(s) on preflight capacity refusal, want 0", ctrl.updates)
	}
}
