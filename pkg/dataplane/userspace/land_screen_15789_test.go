package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #15789/#20319: the Go sync must publish the ingress zone's resolved
// ScreenProfile.land / alarm-without-drop posture into
// userspace_land_screen so the XDP shim honours it on its terminal
// kernel-pass arms. FAIL-ON-REVERT: reverting
// buildUserspaceLandScreenEntries to publish nothing drops screened
// LAND-enforcing zones (resolved + absent reads PASS) and breaks audit
// accounting.
func TestBuildUserspaceLandScreenEntries15789(t *testing.T) {
	snap := &ConfigSnapshot{
		Screens: []ScreenProfileSnapshot{
			{Zone: "dropzone", Land: true},
			{Zone: "auditzone", Land: true, AlarmWithoutDrop: true},
			{Zone: "passzone", Land: false, SynFin: true},
		},
		ScreenMissingProfiles: []ScreenMissingProfileRef{
			{Zone: "ghostzone", Profile: "ghost"},
		},
		ScreenInertProfiles: []ScreenMissingProfileRef{
			{Zone: "inertdrop", Profile: "empty"},
			{Zone: "inertaudit", Profile: "auditonly", AlarmWithoutDrop: true},
		},
	}
	got := buildUserspaceLandScreenEntries(snap)

	if v, ok := got[config.StableZoneID("dropzone")]; !ok || v != landScreenDrop {
		t.Errorf("dropzone = (%d, %v), want (landScreenDrop, true): LAND enabled without audit must drop", v, ok)
	}
	if v, ok := got[config.StableZoneID("auditzone")]; !ok || v != landScreenAlarm {
		t.Errorf("auditzone = (%d, %v), want (landScreenAlarm, true): LAND under alarm-without-drop must alarm without dropping", v, ok)
	}
	if v, ok := got[config.StableZoneID("passzone")]; !ok || v != landScreenPass {
		t.Errorf("passzone = (%d, %v), want (landScreenPass, true): LAND disabled publishes an explicit PASS row marking the zone resolved", v, ok)
	}
	// Missing profile: the worker substitutes conservative_default
	// (LAND on, no audit flag to read) — drop.
	if v, ok := got[config.StableZoneID("ghostzone")]; !ok || v != landScreenDrop {
		t.Errorf("ghostzone = (%d, %v), want (landScreenDrop, true): unresolved profile substitutes the LAND-on default", v, ok)
	}
	// Inert profiles get the same substituted default; the defined
	// profile's audit flag rides the inert ref.
	if v, ok := got[config.StableZoneID("inertdrop")]; !ok || v != landScreenDrop {
		t.Errorf("inertdrop = (%d, %v), want (landScreenDrop, true)", v, ok)
	}
	if v, ok := got[config.StableZoneID("inertaudit")]; !ok || v != landScreenAlarm {
		t.Errorf("inertaudit = (%d, %v), want (landScreenAlarm, true)", v, ok)
	}
	if len(got) != 6 {
		t.Errorf("entries = %v, want exactly 6 rows", got)
	}

	// Nil snapshot publishes nothing; paired with an empty
	// userspace_wg_ingress_zones map, every arrival is unresolved
	// (zone_id == 0) and fails closed to DROP at the shim.
	if got := buildUserspaceLandScreenEntries(nil); len(got) != 0 {
		t.Errorf("nil snapshot entries = %v, want empty", got)
	}
}

// #20319: verify the resolved-absent vs fail-closed quarantine contract in
// buildUserspaceLandScreenEntries:
//   - an unscreened resolved zone omits a land_screen row (resolved + absent =
//     LAND_SCREEN_PASS at the shim, matching the worker's no-screen posture);
//   - a non-colliding DroppedEnforcementChild zone receives an explicit
//     landScreenDrop row as defense in depth (in addition to its unzoned
//     zone_id == 0 fail-closed isolation);
//   - a DroppedEnforcementChild zone colliding with a surviving zone does NOT
//     overwrite the survivor's published disposition.
func TestBuildUserspaceLandScreenEntriesQuarantineAndUnscreened20319(t *testing.T) {
	poisonedID := config.StableZoneID("poisoned-zone")
	unscreenedID := config.StableZoneID("unscreened-zone")
	passID := config.StableZoneID("survivor-pass")

	snap := &ConfigSnapshot{
		Zones: []ZoneSnapshot{
			{Name: "unscreened-zone", ID: unscreenedID},
			{Name: "survivor-pass", ID: passID},
		},
		Screens: []ScreenProfileSnapshot{
			{Zone: "survivor-pass", Land: false, SynFin: true},
		},
		Config: &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"unscreened-zone": {Name: "unscreened-zone"},
					"survivor-pass":   {Name: "survivor-pass"},
					"poisoned-zone":   {Name: "poisoned-zone", DroppedEnforcementChild: true},
				},
			},
		},
	}

	got := buildUserspaceLandScreenEntries(snap)
	if _, exists := got[unscreenedID]; exists {
		t.Errorf("unscreened-zone should omit land_screen row (resolved-absent = PASS), got %d", got[unscreenedID])
	}
	if v, ok := got[passID]; !ok || v != landScreenPass {
		t.Errorf("survivor-pass = (%d, %v), want (landScreenPass, true)", v, ok)
	}
	if v, ok := got[poisonedID]; !ok || v != landScreenDrop {
		t.Errorf("poisoned-zone = (%d, %v), want (landScreenDrop, true): non-colliding DroppedEnforcementChild must get explicit DROP row", v, ok)
	}

	// If a DroppedEnforcementChild zone collides with a surviving zone's ID,
	// the survivor's row must remain intact.
	snap.Zones = append(snap.Zones, ZoneSnapshot{Name: "colliding-survivor", ID: poisonedID})
	gotWithSurvivor := buildUserspaceLandScreenEntries(snap)
	if _, exists := gotWithSurvivor[poisonedID]; exists {
		t.Errorf("colliding survivor's ID must not be poisoned with a DROP row, got %d", gotWithSurvivor[poisonedID])
	}
}
