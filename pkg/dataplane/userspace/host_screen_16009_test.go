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
				Zone:             "floodaudit",
				UDPFloodThreshold: 500,
				AlarmWithoutDrop: true,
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
	if err := checkHostScreenCapacity(userspaceHostScreenMapCapacity); err != nil {
		t.Fatalf("at capacity returned error: %v", err)
	}
	if err := checkHostScreenCapacity(userspaceHostScreenMapCapacity + 1); err == nil {
		t.Fatal("over capacity returned nil, want error")
	}
}

func TestHostScreenConstantsMatchRustShim16009(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "userspace-xdp", "src", "host_screen.rs"))
	if err != nil {
		t.Fatalf("read host_screen.rs: %v", err)
	}
	re := regexp.MustCompile(`(?m)^pub const (HOST_SCREEN_[A-Z0-9_]+): u16 = 1 << (\d+);`)
	rustBits := map[string]uint16{}
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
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
}

func TestSyncUserspaceHostScreenMapReconcilesAndReapsStale16009(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("RemoveMemlock: %v", err)
	}
	m := New()
	hostMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    4,
		ValueSize:  2,
		MaxEntries: 64,
	})
	if err != nil {
		skipIfBPFMapUnavailable(t, "new userspace_host_screen map", err)
	}
	defer hostMap.Close()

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
	for k, wantVal := range desired {
		if err := hostMap.Lookup(k, &gotVal); err != nil || gotVal != wantVal {
			t.Fatalf("zone %d = (%#04x, %v), want (%#04x, nil)", k, gotVal, err, wantVal)
		}
	}
	// Idempotent second sync.
	if err := m.syncUserspaceHostScreenMapLocked(hostMap, desired); err != nil {
		t.Fatalf("second syncUserspaceHostScreenMapLocked: %v", err)
	}
}
